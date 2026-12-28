import axios from "axios";
import { API } from "@/lib/api";
import { getErrorMessage } from "@/lib/errors";

const id = (value) => encodeURIComponent(value);

export const reportsUrl = (repoId, scanId) => `${API}/repositories/${id(repoId)}/test-reports?scan_id=${id(scanId)}`;
export const reportUrl = (repoId, reportId, format) =>
  `${API}/repositories/${id(repoId)}/test-reports/${id(reportId)}?format=${format}`;

/** A refusal's reasons as a list. The server sends one sentence, or several when signing is blocked. */
export function reasonsOf(error) {
  const detail = error?.response?.data?.detail;
  if (Array.isArray(detail) && detail.every((line) => typeof line === "string")) return detail;
  return [getErrorMessage(error)];
}

export const createDraft = (repoId, scanId, evidence) =>
  axios.post(`${API}/repositories/${id(repoId)}/test-reports`, { scan_id: scanId, evidence });

export const signReport = (repoId, reportId, body) =>
  axios.post(`${API}/repositories/${id(repoId)}/test-reports/${id(reportId)}/sign-off`, body);

/** The report's HTML as text, for the sandboxed preview. */
export const loadHtml = async (repoId, reportId) =>
  (await axios.get(reportUrl(repoId, reportId, "html"), { responseType: "text" })).data;

export const loadDocument = async (repoId, reportId) => (await axios.get(reportUrl(repoId, reportId, "json"))).data;
