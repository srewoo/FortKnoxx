import axios from "axios";
import { getErrorMessage } from "@/lib/errors";

/** The file name the server chose (`Content-Disposition`), or `fallback`. */
export function serverFileName(headers, fallback) {
  const header = headers?.["content-disposition"] ?? "";
  const match = /filename="?([^";]+)"?/i.exec(header);
  // Never a path: the name ends up in the browser's save dialog.
  const name = match?.[1]?.replace(/[\\/]/g, "_").trim();
  return name || fallback;
}

/** A refused download arrives as a Blob; read the server's sentence out of it. */
export async function downloadError(error) {
  const body = error?.response?.data;
  if (body && typeof body.text === "function") {
    try {
      const parsed = JSON.parse(await body.text());
      return getErrorMessage({ response: { data: parsed }, message: error.message });
    } catch {
      return error.message || "The file could not be downloaded";
    }
  }
  return getErrorMessage(error);
}

function save(blob, name) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

/**
 * Fetches `url` as a file and saves it. Asking with `axios` (not a new tab) means a
 * refusal such as "The scan is still running" comes back as a sentence to show.
 * @returns {Promise<string>} the name the file was saved under.
 */
export async function downloadFile(url, fallbackName, { params } = {}) {
  let response;
  try {
    response = await axios.get(url, { params, responseType: "blob" });
  } catch (error) {
    throw new Error(await downloadError(error));
  }
  const name = serverFileName(response.headers, fallbackName);
  save(response.data, name);
  return name;
}
