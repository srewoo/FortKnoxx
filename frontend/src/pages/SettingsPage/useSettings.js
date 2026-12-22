import useApiKeyActions from "./useApiKeyActions";
import useGitActions from "./useGitActions";
import useScannerActions from "./useScannerActions";
import useSettingsState from "./useSettingsState";

export default function useSettings() {
  const s = useSettingsState();
  const git = useGitActions(s);
  const scanner = useScannerActions(s);
  const keys = useApiKeyActions(s);

  return { ...s, ...git, ...scanner, ...keys };
}
