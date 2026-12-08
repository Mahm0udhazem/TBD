import hashlib
import json
import os
import time
from pathlib import Path

try:
    import tbd_core
except ImportError:
    tbd_core = None

class QuarantineManager:
    """
    Secure Quarantine Vault:
    Isolates malicious files by obfuscating their payload with a reversible
    XOR mask (not cryptographic encryption), and storing metadata for safe
    recovery or permanent deletion.
    """

    VAULT_DIR = Path.home() / ".tbd_quarantine"
    METADATA_FILE = VAULT_DIR / "quarantine_manifest.json"
    KEY_FILE = VAULT_DIR / "vault.key"
    XOR_KEY = 0x5A  # Fallback mask when the native core is unavailable

    @classmethod
    def _ensure_vault(cls):
        cls.VAULT_DIR.mkdir(parents=True, exist_ok=True)
        if not cls.METADATA_FILE.exists():
            with open(cls.METADATA_FILE, "w", encoding="utf-8") as f:
                json.dump({}, f)

    @classmethod
    def _get_key(cls) -> bytes:
        cls._ensure_vault()
        if not cls.KEY_FILE.exists():
            cls.KEY_FILE.write_bytes(tbd_core.generate_key())
            try:
                os.chmod(cls.KEY_FILE, 0o600)
            except OSError:
                pass
        return cls.KEY_FILE.read_bytes()

    @classmethod
    def _read_manifest(cls) -> dict:
        cls._ensure_vault()
        try:
            with open(cls.METADATA_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except FileNotFoundError:
            return {}
        except Exception:
            # An unreadable index used to be replaced with {} on the next
            # write, which lost every quarantined file at once. Keep the
            # evidence beside it and start clean rather than overwrite it.
            try:
                stamp = time.strftime("%Y%m%d-%H%M%S")
                cls.METADATA_FILE.replace(cls.METADATA_FILE.with_name(
                    cls.METADATA_FILE.name + ".corrupt-" + stamp))
            except Exception:
                pass
            return {}

    @classmethod
    def _write_manifest(cls, manifest: dict):
        cls._ensure_vault()
        # Write beside the real file and swap it in, so a crash halfway through
        # cannot leave a truncated index behind.
        temp = cls.METADATA_FILE.with_name(cls.METADATA_FILE.name + ".tmp")
        with open(temp, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=4)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, cls.METADATA_FILE)

    @classmethod
    def quarantine_file(cls, filepath: str, threat_name: str, detection_source: str = "Behavioral") -> tuple[bool, str]:
        """
        Quarantines a target file:
        1. Reads file bytes and calculates SHA-256.
        2. Obfuscates bytes using XOR mask to neutralize execution.
        3. Saves as .tbdq inside quarantine vault.
        4. Removes original file.
        5. Saves metadata.
        """
        p = Path(filepath)
        if not p.is_file():
            return False, "File does not exist."

        try:
            raw_bytes = p.read_bytes()
            file_hash = hashlib.sha256(raw_bytes).hexdigest()
            file_size = len(raw_bytes)

            # Prefer authenticated encryption from the native core. The XOR
            # mask is kept as a fallback for installations without Rust.
            # The field is called `protection`, not `encryption`, because the
            # fallback is a fixed XOR mask: it stops a file from executing, and
            # anyone with the vault can reverse it. Only the native path is
            # encryption, and the UI and docs say so.
            protection = "obfuscated-xor"
            stored_bytes = bytes([b ^ cls.XOR_KEY for b in raw_bytes])
            if tbd_core is not None:
                try:
                    stored_bytes = tbd_core.seal(cls._get_key(), raw_bytes)
                    protection = "aes-gcm"
                except Exception:
                    protection = "obfuscated-xor"

            cls._ensure_vault()
            quarantine_filename = f"{file_hash[:16]}.tbdq"
            vault_target = cls.VAULT_DIR / quarantine_filename
            vault_target.write_bytes(stored_bytes)

            # Record the manifest before removing the original. If anything
            # fails after this point, roll back so the file is never lost.
            manifest = cls._read_manifest()
            manifest[file_hash] = {
                "id": file_hash[:16],
                "original_path": str(p.resolve()),
                "filename": p.name,
                "threat_name": threat_name,
                "detection_source": detection_source,
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "file_size": file_size,
                "protection": protection,
                "vault_file": str(vault_target.resolve())
            }
            try:
                cls._write_manifest(manifest)
                p.unlink(missing_ok=True)
            except Exception:
                vault_target.unlink(missing_ok=True)
                manifest.pop(file_hash, None)
                try:
                    cls._write_manifest(manifest)
                except Exception:
                    pass
                if not p.exists():
                    p.write_bytes(raw_bytes)
                raise

            return True, f"Threat successfully quarantined: {p.name}"
        except Exception as e:
            return False, f"Failed to quarantine file: {str(e)}"

    @classmethod
    def restore_file(cls, threat_id: str) -> tuple[bool, str]:
        """Restores a quarantined file back to its original location."""
        manifest = cls._read_manifest()
        target_hash = None
        for h, item in manifest.items():
            if item.get("id") == threat_id or h == threat_id:
                target_hash = h
                break

        if not target_hash:
            return False, "Threat ID not found in vault."

        item = manifest[target_hash]
        vault_path = Path(item["vault_file"])
        orig_path = Path(item["original_path"])

        if not vault_path.exists():
            return False, "Quarantine storage file missing."

        try:
            payload = vault_path.read_bytes()
            protection = item.get("protection") or item.get("encryption") or ""
            if protection == "aes-gcm" and tbd_core is not None:
                original_bytes = tbd_core.open_bytes(cls._get_key(), payload)
            else:
                # The XOR mask is symmetric, so entries written by the fallback
                # (and legacy entries) still restore cleanly.
                original_bytes = bytes([b ^ cls.XOR_KEY for b in payload])
            
            restored_hash = hashlib.sha256(original_bytes).hexdigest()
            if restored_hash != target_hash:
                return False, ("The vault copy does not match the hash recorded "
                               "when it was quarantined. Refusing to write it "
                               "back; the entry is kept.")

            orig_path.parent.mkdir(parents=True, exist_ok=True)
            # Write beside the target and swap in, so a failure part way
            # through cannot leave a half file where the original was.
            staged = orig_path.with_name(orig_path.name + ".tbd-restore")
            staged.write_bytes(original_bytes)
            os.replace(staged, orig_path)

            # Remove from vault and manifest
            vault_path.unlink(missing_ok=True)
            del manifest[target_hash]
            cls._write_manifest(manifest)

            return True, f"File successfully restored to: {str(orig_path)}"
        except Exception as e:
            return False, f"Restoration error: {str(e)}"

    @classmethod
    def delete_quarantined_file(cls, threat_id: str) -> tuple[bool, str]:
        """Permanently purges a quarantined file from storage."""
        manifest = cls._read_manifest()
        target_hash = None
        for h, item in manifest.items():
            if item.get("id") == threat_id or h == threat_id:
                target_hash = h
                break

        if not target_hash:
            return False, "Threat ID not found."

        item = manifest[target_hash]
        vault_path = Path(item["vault_file"])
        vault_path.unlink(missing_ok=True)
        del manifest[target_hash]
        cls._write_manifest(manifest)
        return True, "File permanently deleted from quarantine vault."

    @classmethod
    def get_all_quarantined(cls) -> list:
        manifest = cls._read_manifest()
        return list(manifest.values())
