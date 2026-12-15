/* Real scoring in the browser: the repository's own feature extractor and tree
   model, run under Pyodide (CPython compiled to WebAssembly). Nothing here
   re-implements the model; it loads core/ml/*.py and model.json.gz unchanged,
   which is why the number a visitor sees is the number the program gives. */

const PYODIDE_URL = "https://cdn.jsdelivr.net/pyodide/v0.26.4/full/";
const FILES = [
  "demo/py/core/__init__.py",
  "demo/py/core/ml/__init__.py",
  "demo/py/core/ml/murmur.py",
  "demo/py/core/ml/scorer.py",
  "demo/py/core/ml/pefeatures.py",
];

let pyodideReady = null;

function setStatus(text) {
  const el = document.getElementById("demoStatus");
  if (el) el.textContent = text;
}

function showResult(html) {
  const el = document.getElementById("demoResult");
  if (el) el.innerHTML = html;
}

async function bootPyodide() {
  if (pyodideReady) return pyodideReady;
  pyodideReady = (async () => {
    setStatus("Loading the Python runtime (about 12 MB, once)…");
    const script = document.createElement("script");
    script.src = PYODIDE_URL + "pyodide.js";
    document.head.appendChild(script);
    await new Promise((resolve, reject) => {
      script.onload = resolve;
      script.onerror = () => reject(new Error("the runtime could not be fetched"));
    });
    const py = await loadPyodide({ indexURL: PYODIDE_URL });
    setStatus("Loading numpy…");
    await py.loadPackage("numpy");
    setStatus("Loading TBD's extractor and model…");
    for (const path of FILES) {
      const text = await (await fetch(path)).text();
      py.FS.mkdirTree(path.split("/").slice(0, -1).join("/"));
      py.FS.writeFile("/" + path, text);
    }
    const model = new Uint8Array(await (await fetch("demo/model.json.gz")).arrayBuffer());
    py.FS.writeFile("/demo/model.json.gz", model);
    py.runPython(`
import sys
sys.path.insert(0, "/demo/py")
from core.ml.scorer import TreeModel
from core.ml.pefeatures import PEFeatures
_model = TreeModel("/demo/model.json.gz")
_features = PEFeatures()

def score_bytes(data):
    if data[:2] != b"MZ":
        return None
    vector = _features.extract("", bytez=bytes(data))
    return float(_model.score(vector))
`);
    setStatus("");
    return py;
  })();
  return pyodideReady;
}

async function scoreFile(file) {
  const started = performance.now();
  showResult("");
  try {
    const py = await bootPyodide();
    const data = new Uint8Array(await file.arrayBuffer());
    py.FS.writeFile("/tmp/dropped.bin", data);
    const score = py.runPython(
      "score_bytes(open('/tmp/dropped.bin','rb').read())"
    );
    const seconds = ((performance.now() - started) / 1000).toFixed(1);
    if (score === null || score === undefined) {
      showResult(`<p class="demo-out demo-out--no"><b>${escapeHtml(file.name)}</b> is not a Windows executable, so the model has nothing to say about it. It scores PE files only.</p>`);
      return;
    }
    const s = Number(score);
    const above = s >= 0.91;
    showResult(`
      <p class="demo-out">
        <b>${escapeHtml(file.name)}</b> scored
        <span class="demo-score">${s.toFixed(3)}</span> of 1.00
        ${above ? "· at or above the 0.91 attention line" : "· below the 0.91 attention line"}.
      </p>
      <p class="demo-note">Computed here, in this tab, by TBD's own extractor and model.
      A score is context: it never decides a verdict and it can never quarantine anything.
      ${data.length.toLocaleString()} bytes, ${seconds} s including the one-time runtime load.</p>`);
  } catch (err) {
    showResult(`<p class="demo-out demo-out--no">The model could not run here: ${escapeHtml(String(err))}.</p>`);
    setStatus("");
  }
}

function escapeHtml(s) {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

window.addEventListener("DOMContentLoaded", () => {
  const input = document.getElementById("demoFile");
  const drop = document.getElementById("demoDrop");
  if (!input || !drop) return;
  input.addEventListener("change", () => {
    if (input.files && input.files[0]) scoreFile(input.files[0]);
  });
  ["dragenter", "dragover"].forEach((ev) =>
    drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach((ev) =>
    drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
  drop.addEventListener("drop", (e) => {
    const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
    if (file) scoreFile(file);
  });
  // A test hook, so a browser run can prove scoring without a human dragging:
  //   tbdDemoScore(new Uint8Array([...]), "name.exe")
  window.tbdDemoScore = async (bytes, name) => {
    const file = new File([bytes], name || "dropped.bin");
    await scoreFile(file);
    return document.getElementById("demoResult").textContent.trim();
  };
});
