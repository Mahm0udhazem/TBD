use aes_gcm::{
    aead::{Aead, AeadCore, KeyInit, OsRng},
    Aes256Gcm, Key, Nonce,
};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use serde_json::json;
use std::collections::HashMap;

fn shannon(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut freq: HashMap<u8, usize> = HashMap::new();
    for byte in data {
        *freq.entry(*byte).or_insert(0) += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for count in freq.values() {
        let p = *count as f64 / len;
        if p > 0.0 {
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn contains(lower: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > lower.len() {
        return false;
    }
    lower.windows(needle.len()).any(|window| window == needle)
}

/// Fast Shannon entropy over raw bytes.
#[pyfunction]
fn entropy(data: &[u8]) -> f64 {
    shannon(data)
}

/// Static heuristic analysis in Rust. Returns a JSON string compatible with
/// the Python scanner telemetry dictionary.
#[pyfunction]
fn scan_bytes(data: &[u8], sensitivity: &str) -> String {
    let mut risk: i32 = 0;
    let mut findings: Vec<String> = Vec::new();
    let mut sections: Vec<serde_json::Value> = Vec::new();
    let mut matched_apis: Vec<String> = Vec::new();

    let overall = shannon(data);
    let lower: Vec<u8> = data.iter().map(|b| b.to_ascii_lowercase()).collect();
    let is_pe = data.starts_with(b"MZ");

    if is_pe {
        if let Some(pe_offset) = read_u32(data, 0x3c) {
            let pe = pe_offset as usize;
            if data.get(pe..pe + 4) == Some(&b"PE\0\0"[..]) {
                if let (Some(count), Some(opt_size)) =
                    (read_u16(data, pe + 6), read_u16(data, pe + 20))
                {
                    let table = pe + 24 + opt_size as usize;
                    for index in 0..count as usize {
                        let header = table + index * 40;
                        let Some(name_bytes) = data.get(header..header + 8) else { break };
                        let name = String::from_utf8_lossy(
                            &name_bytes.iter().take_while(|b| **b != 0).cloned().collect::<Vec<_>>(),
                        )
                        .to_string();
                        let Some(raw_size) = read_u32(data, header + 16) else { break };
                        let Some(raw_ptr) = read_u32(data, header + 20) else { break };
                        if raw_ptr as usize > data.len() {
                            continue;
                        }
                        let end = std::cmp::min(data.len(), raw_ptr as usize + (raw_size as usize).min(data.len()));
                        let section_data = &data[raw_ptr as usize..end];
                        let section_entropy = shannon(section_data);
                        sections.push(json!({
                            "name": name,
                            "entropy": (section_entropy * 100.0).round() / 100.0,
                            "size": raw_size
                        }));
                        if section_entropy > 7.2 {
                            risk += 35;
                            findings.push(format!(
                                "High entropy section '{}' ({:.2}/8.0) indicating packing/encryption.",
                                name, section_entropy
                            ));
                        }
                        let lower_name = name.to_ascii_lowercase();
                        if ["upx", "aspack", "mpress", "themida", "vmp"]
                            .iter().any(|packer| lower_name.contains(packer))
                        {
                            risk += 25;
                            findings.push(format!("Recognized packer section identified: {}", name));
                        }
                    }
                }
            }
        }
    }

    let apis: [(&str, &[&str]); 4] = [
        (
            "Injection",
            &["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "QueueUserAPC", "SetThreadContext"],
        ),
        (
            "Surveillance",
            &["SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyState"],
        ),
        (
            "Evasion",
            &["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "OutputDebugStringA"],
        ),
        (
            "RansomwareCrypto",
            &["CryptEncrypt", "CryptGenKey", "BCryptEncrypt", "CryptAcquireContextA", "CryptAcquireContextW"],
        ),
    ];
    for (category, names) in apis {
        for api in names {
            if contains(&lower, api.to_ascii_lowercase().as_bytes()) {
                matched_apis.push(format!("{} [{}]", api, category));
                risk += 15;
            }
        }
    }

    let ransom_strings: [&[u8]; 7] = [
        b"your personal files are encrypted",
        b"all your files have been encrypted",
        b"decrypt your files",
        b"readme_decrypt",
        b"tor browser",
        b"bitcoin",
        b".onion",
    ];
    for pattern in ransom_strings {
        if contains(&lower, pattern) {
            risk += 50;
            findings.push(format!(
                "Ransomware signature phrase detected: '{}'",
                String::from_utf8_lossy(pattern)
            ));
        }
    }

    let script_flags: [&[u8]; 8] = [
        b"-w hidden",
        b"-windowstyle hidden",
        b"downloadstring",
        b"invoke-expression",
        b"iex",
        b"wscript.shell",
        b"cmd.exe /c",
        b"certutil -urlcache",
    ];
    for pattern in script_flags {
        if contains(&lower, pattern) {
            risk += 25;
            findings.push(format!(
                "Malicious script invocation pattern: '{}'",
                String::from_utf8_lossy(pattern)
            ));
        }
    }

    if overall > 7.4 && !is_pe {
        risk += 35;
        findings.push(format!("High overall Shannon entropy: {:.2}/8.0", overall));
    }

    risk = std::cmp::min(risk, 100);
    let (malicious_at, suspicious_at) = match sensitivity {
        "High" => (50, 25),
        "Strict" => (40, 20),
        _ => (60, 30),
    };
    let verdict = if risk >= malicious_at {
        "MALICIOUS"
    } else if risk >= suspicious_at {
        "SUSPICIOUS"
    } else {
        "CLEAN"
    };

    let window_peak = max_window_entropy(data, 4096);

    json!({
        "overall_entropy": (overall * 100.0).round() / 100.0,
        "max_window_entropy": (window_peak * 100.0).round() / 100.0,
        "is_pe": is_pe,
        "pe_sections": sections,
        "matched_apis": matched_apis,
        "risk_score": risk,
        "verdict": verdict,
        "findings": findings
    })
    .to_string()
}

/// Highest entropy across fixed-size windows, useful for finding encrypted
/// blobs hidden inside otherwise normal files.
#[pyfunction]
fn max_window_entropy(data: &[u8], window: usize) -> f64 {
    if data.is_empty() || window == 0 || window > data.len() {
        return 0.0;
    }
    let mut maximum = 0.0;
    for chunk in data.chunks(window) {
        if chunk.len() == window {
            let value = shannon(chunk);
            if value > maximum {
                maximum = value;
            }
        }
    }
    maximum
}

/// Authenticated encryption for the quarantine vault. Output is nonce || ciphertext.
#[pyfunction]
fn generate_key(py: Python<'_>) -> PyObject {
    let key = Aes256Gcm::generate_key(&mut OsRng);
    PyBytes::new(py, key.as_slice()).into()
}

#[pyfunction]
fn seal(py: Python<'_>, key: &[u8], data: &[u8]) -> PyResult<PyObject> {
    if key.len() != 32 {
        return Err(PyValueError::new_err("key must be 32 bytes"));
    }
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let encrypted = cipher
        .encrypt(&nonce, data)
        .map_err(|_| PyValueError::new_err("encryption failed"))?;
    let mut output = nonce.to_vec();
    output.extend_from_slice(&encrypted);
    Ok(PyBytes::new(py, &output).into())
}

#[pyfunction]
fn open_bytes(py: Python<'_>, key: &[u8], payload: &[u8]) -> PyResult<PyObject> {
    if key.len() != 32 || payload.len() < 12 {
        return Err(PyValueError::new_err("invalid key or payload"));
    }
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let nonce = Nonce::from_slice(&payload[..12]);
    let decrypted = cipher
        .decrypt(nonce, &payload[12..])
        .map_err(|_| PyValueError::new_err("authentication failed"))?;
    Ok(PyBytes::new(py, &decrypted).into())
}

/// Native behavioral scoring. Returns a JSON string with score and reasons.
#[pyfunction]
fn evaluate_behavior(name: &str, cmdline: &str, exe_path: &str, parent_name: &str) -> String {
    let mut score: i32 = 0;
    let mut reasons: Vec<String> = Vec::new();
    let lower_name = name.to_ascii_lowercase();
    let lower_cmd = cmdline.to_ascii_lowercase();
    let lower_exe = exe_path.to_ascii_lowercase();
    let lower_parent = parent_name.to_ascii_lowercase();

    let risky: [(&str, &[&str]); 13] = [
        ("powershell", &["-enc", "-encodedcommand", "downloadstring", "bypass", "hidden", "invoke-expression", "iex", "net.webclient"]),
        ("pwsh", &["-enc", "-encodedcommand", "downloadstring", "bypass", "hidden", "invoke-expression", "iex"]),
        ("vssadmin", &["delete", "shadows", "resize", "shadowstorage"]),
        ("wmic", &["shadowcopy", "delete", "process", "call", "create"]),
        ("bcdedit", &["recoveryenabled", "bootstatuspolicy", "ignoreallfailures"]),
        ("wbadmin", &["delete", "catalog", "systemstatebackup"]),
        ("certutil", &["-urlcache", "-split", "decode"]),
        ("bitsadmin", &["/transfer", "download"]),
        ("mshta", &["javascript:", "vbscript:", "http://", "https://"]),
        ("cscript", &[".vbs", ".js", "appdata", "temp"]),
        ("wscript", &[".vbs", ".js", "appdata", "temp"]),
        ("regsvr32", &["/s", "/u", "/i:", "scrobj.dll"]),
        ("rundll32", &["javascript:", "shell32.dll,shellexec_rundll", "appdata", "temp"]),
    ];
    for (binary, flags) in risky {
        if lower_name.contains(binary) {
            let matched: Vec<&str> = flags.iter().copied().filter(|flag| lower_cmd.contains(flag)).collect();
            if !matched.is_empty() {
                score += (matched.len() * 35) as i32;
                reasons.push(format!("Suspicious LOLBin invocation ({}) with flags: {}", lower_name, matched.join(", ")));
            }
        }
    }

    let vulnerable: [(&str, &[&str]); 6] = [
        ("winword.exe", &["cmd.exe", "powershell.exe", "cscript.exe", "wscript.exe"]),
        ("excel.exe", &["cmd.exe", "powershell.exe", "cscript.exe", "wscript.exe"]),
        ("powerpnt.exe", &["cmd.exe", "powershell.exe"]),
        ("acrord32.exe", &["cmd.exe", "powershell.exe"]),
        ("acrobat.exe", &["cmd.exe", "powershell.exe"]),
        ("outlook.exe", &["cmd.exe", "powershell.exe", "powershell_ise.exe"]),
    ];
    for (parent, children) in vulnerable {
        if lower_parent == parent && children.contains(&lower_name.as_str()) {
            score += 80;
            reasons.push(format!("Dangerous Parent-Child lineage: {} spawned shell {}", parent, lower_name));
        }
    }

    let temp_hints = ["appdata\\local\\temp", "\\appdata\\roaming", "/tmp/", "/var/folders/"];
    if temp_hints.iter().any(|hint| lower_exe.contains(hint)) {
        let hidden = ["-w hidden", "-windowstyle hidden", "/min", "start /b"];
        if hidden.iter().any(|flag| lower_cmd.contains(flag)) {
            score += 75;
            reasons.push(format!("Hidden process execution from a temporary directory: {}", lower_name));
        }
    }

    json!({ "score": std::cmp::min(score, 100), "reasons": reasons }).to_string()
}

#[pymodule]
fn tbd_core(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(entropy, module)?)?;
    module.add_function(wrap_pyfunction!(scan_bytes, module)?)?;
    module.add_function(wrap_pyfunction!(max_window_entropy, module)?)?;
    module.add_function(wrap_pyfunction!(generate_key, module)?)?;
    module.add_function(wrap_pyfunction!(seal, module)?)?;
    module.add_function(wrap_pyfunction!(open_bytes, module)?)?;
    module.add_function(wrap_pyfunction!(evaluate_behavior, module)?)?;
    Ok(())
}
