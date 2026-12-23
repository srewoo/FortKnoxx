import SecretField from "./SecretField";

const FIELDS = [
  { id: "openai", name: "openai_api_key", label: "OpenAI API Key", placeholder: "sk-..." },
  { id: "anthropic", name: "anthropic_api_key", label: "Anthropic (Claude) API Key", placeholder: "sk-ant-..." },
  { id: "gemini", name: "gemini_api_key", label: "Google Gemini API Key", placeholder: "AIza..." },
];

export default function LlmKeyFields({ apiKeyStatus, apiKeys, deleteApiKey, editApiKey, keyErrors }) {
  return (
    <>
      <div className="font-semibold text-sm text-muted-foreground">LLM API Keys</div>
      {FIELDS.map(({ name, ...field }) => (
        <SecretField
          key={name}
          {...field}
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
