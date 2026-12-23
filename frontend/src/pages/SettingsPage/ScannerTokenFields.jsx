import SecretField from "./SecretField";

const FIELDS = [
  {
    id: "snyk",
    name: "snyk_token",
    label: "Snyk Token",
    placeholder: "Enter Snyk token...",
    emptyText: "Optional - for Snyk scanner",
  },
];

export default function ScannerTokenFields({ apiKeyStatus, apiKeys, deleteApiKey, editApiKey, keyErrors }) {
  return (
    <>
      <div className="font-semibold text-sm text-muted-foreground">Scanner Tokens</div>
      {FIELDS.map(({ name, ...field }) => (
        <SecretField
          key={name}
          {...field}
          optional
          configured={apiKeyStatus[name]}
          error={keyErrors[name]}
          value={apiKeys[name]}
          onChange={(value) => editApiKey(name, value)}
          onDelete={() => deleteApiKey(name)}
        />
      ))}
    </>
  );
}
