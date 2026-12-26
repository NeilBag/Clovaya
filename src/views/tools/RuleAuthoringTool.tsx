import { useState } from "react";
import { api } from "../../api";
import { useApp } from "../../app-context";
import { Icon } from "../../components/ui";
import { ToolHeader, ToolNote, errorText } from "./shared";

export function RuleAuthoringTool() {
  const { notify } = useApp();
  const [text, setText] = useState("");
  const [errors, setErrors] = useState<string[]>([]);
  const [validatedText, setValidatedText] = useState<string | null>(null);
  const [validating, setValidating] = useState(false);
  const [filename, setFilename] = useState("my-rules");
  const [installing, setInstalling] = useState(false);
  const [dryRunResult, setDryRunResult] = useState("");

  async function dryRun() {
    if (!text.trim()) {
      notify("Paste a rule pack first.", "error");
      return;
    }
    try {
      setDryRunResult(await api.rulesDryRun(text));
    } catch (error) {
      notify(errorText(error), "error");
    }
  }

  async function validate() {
    setValidating(true);
    try {
      const res = await api.rulesValidate(text);
      setErrors(res);
      setValidatedText(res.length === 0 ? text : null);
      if (res.length === 0) notify("Rule pack is valid.", "success");
      else notify("Validation found errors.", "error");
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setValidating(false);
    }
  }

  async function install() {
    if (validatedText !== text) {
      notify("Validate this exact text before installing it.", "error");
      return;
    }
    if (!filename.trim()) {
      notify("Enter a file name for the rule pack.", "error");
      return;
    }
    setInstalling(true);
    try {
      const saved = await api.rulesSave(text, filename.trim());
      notify(`Rule pack saved to ${saved}. Restart Clovaya to load it.`, "success");
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setInstalling(false);
    }
  }

  return (
    <div>
      <ToolHeader
        title="Rule authoring."
        lede="Paste a rule pack (INI) to validate it, then install it into the local Rules folder. Restart Clovaya to load new rules."
      />
      <textarea
        className="code-block"
        style={{ width: "100%", minHeight: 240 }}
        value={text}
        onChange={(e) => {
          setText(e.target.value);
          setValidatedText(null);
          setErrors([]);
        }}
      />
      <div className="tool-actions">
        <button className="btn primary" onClick={validate} disabled={validating}>
          {validating ? <span className="spinner" aria-hidden="true" /> : <Icon name="disk" />}
          {validating ? "Validating…" : "Validate"}
        </button>
        <label className="field">
          <span>File name</span>
          <input value={filename} onChange={(e) => setFilename(e.target.value)} />
        </label>
        <button
          className="btn secondary"
          onClick={dryRun}
          disabled={!text.trim()}
        >
          <Icon name="disk" /> Dry-run preview
        </button>
        <button
          className="btn secondary"
          onClick={install}
          disabled={
            installing || !text.trim() || errors.length > 0 || validatedText !== text
          }
        >
          {installing ? <span className="spinner" aria-hidden="true" /> : <Icon name="disk" />}
          {installing ? "Installing…" : "Install validated pack"}
        </button>
      </div>
      {dryRunResult && <pre className="code-block">{dryRunResult}</pre>}
      {errors.length > 0 && (
        <ul className="path-list">
          {errors.map((e, i) => (
            <li key={i} className="danger">
              {e}
            </li>
          ))}
        </ul>
      )}
      {validatedText === text && text.length > 0 && (
        <p className="tool-note">Validated with no errors. The Rust side checks the text again before saving.</p>
      )}
      <ToolNote>Installed packs are loaded at startup and listed under Options → Rules. Keep your own copies.</ToolNote>
    </div>
  );
}