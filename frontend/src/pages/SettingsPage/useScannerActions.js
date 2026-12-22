import { API } from "@/lib/api";
import { getErrorMessage } from "@/lib/errors";
import axios from "axios";
import { toast } from "sonner";

export default function useScannerActions(s) {
  const {
    fetchSettings,
    scannerConfig,
    scanners,
    setScannerConfig,
  } = s;

  const toggleScanner = async (scannerKey) => {
    const newValue = !scannerConfig[scannerKey];

    // Optimistically update the UI
    setScannerConfig(prev => ({
      ...prev,
      [scannerKey]: newValue
    }));

    try {
      // Backend expects "enable_<key>" (e.g. enable_semgrep, not semgrep)
      await axios.put(`${API}/settings/scanners`, {
        [`enable_${scannerKey}`]: newValue
      });
      toast.success(`Scanner ${newValue ? 'enabled' : 'disabled'}`);
    } catch (error) {
      // Revert on error
      setScannerConfig(prev => ({
        ...prev,
        [scannerKey]: !newValue
      }));
      toast.error(`Failed to update scanner setting: ${getErrorMessage(error)}`);
    }
  };

  const toggleAllScanners = async (enable) => {
    const newConfig = {};
    const updatePayload = {};

    Object.keys(scanners).forEach(key => {
      if (scanners[key].installed) {
        newConfig[key] = enable;
        // Backend expects "enable_<key>" (e.g. enable_semgrep)
        updatePayload[`enable_${key}`] = enable;
      } else {
        newConfig[key] = scannerConfig[key] || false;
      }
    });

    // Optimistically update the UI
    setScannerConfig(newConfig);

    try {
      // Save to backend
      await axios.put(`${API}/settings/scanners`, updatePayload);
      toast.success(`All installed scanners ${enable ? 'enabled' : 'disabled'}`);
    } catch (error) {
      // Revert on error - refetch settings
      fetchSettings();
      toast.error(`Failed to update scanner settings: ${getErrorMessage(error)}`);
    }
  };

  // Check if all installed scanners are enabled
  const allEnabled = Object.keys(scanners).every(key =>
    !scanners[key].installed || scannerConfig[key]
  );
  return {
    allEnabled,
    toggleAllScanners,
    toggleScanner,
  };
}
