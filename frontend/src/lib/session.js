import axios from "axios";
import { API } from "@/lib/api";

const HEADER = "X-CSRF-Token";

/** The session cookie is sent by the browser; this proves the request came from our page. */
export function rememberCsrf(token) {
  const headers = axios.defaults.headers.common;
  if (token) headers[HEADER] = token;
  else delete headers[HEADER];
}

/**
 * Interceptor for failed responses. A tab that outlived a new sign-in elsewhere holds
 * an old token: fetch the current one and send the request once more.
 */
export async function retryAfterCsrf(error) {
  const { response, config } = error ?? {};
  if (response?.status !== 403 || response.data?.detail?.code !== "csrf" || config?.csrfRetried) {
    throw error;
  }
  const { data } = await axios.get(`${API}/auth/me`);
  rememberCsrf(data.csrf_token);
  return axios({ ...config, csrfRetried: true, headers: { ...config.headers, [HEADER]: data.csrf_token } });
}
