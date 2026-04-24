import { type FormEvent, useState } from "react";

const EXAMPLES = [
  {
    label: "LSASS credential dump",
    description:
      "Detect high-rights access (GrantedAccess 0x1fffff or 0x1410) to lsass.exe from any binary other than MsMpEng.exe.",
    technique: "T1003.001",
  },
  {
    label: "Encoded PowerShell",
    description:
      "Detect PowerShell executed with -EncodedCommand or -enc spawned by cmd.exe, Office apps (winword, excel, outlook), wscript, or mshta.",
    technique: "T1059.001",
  },
  {
    label: "AWS admin-policy attach",
    description:
      "Detect CloudTrail events where a principal attaches the AdministratorAccess managed policy via AttachUserPolicy, AttachGroupPolicy, or AttachRolePolicy.",
    technique: "T1098",
  },
];

type Props = {
  onSubmit: (description: string, technique?: string) => void | Promise<void>;
  busy: boolean;
};

export function RequestForm({ onSubmit, busy }: Props) {
  const [description, setDescription] = useState("");
  const [technique, setTechnique] = useState("");

  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (description.trim().length < 3) return;
    void onSubmit(description.trim(), technique.trim() || undefined);
  }

  return (
    <form onSubmit={submit} className="form">
      <label>
        <span>Threat description</span>
        <textarea
          value={description}
          onChange={(e) => setDescription(e.target.value)}
          placeholder="Describe the threat in plain English..."
          rows={6}
          required
        />
      </label>
      <label>
        <span>MITRE ATT&amp;CK technique (optional)</span>
        <input
          value={technique}
          onChange={(e) => setTechnique(e.target.value)}
          placeholder="T1059.001"
        />
      </label>
      <div className="examples">
        <span>Examples:</span>
        {EXAMPLES.map((ex) => (
          <button
            key={ex.label}
            type="button"
            className="chip"
            onClick={() => {
              setDescription(ex.description);
              setTechnique(ex.technique);
            }}
          >
            {ex.label}
          </button>
        ))}
      </div>
      <button type="submit" disabled={busy} className="primary">
        {busy ? "Generating…" : "Generate rule"}
      </button>
    </form>
  );
}
