// OWASP Top 10 Categories mapping
export const OWASP_CATEGORIES = {
  "A01": "Broken Access Control",
  "A02": "Cryptographic Failures",
  "A03": "Injection",
  "A04": "Insecure Design",
  "A05": "Security Misconfiguration",
  "A06": "Vulnerable and Outdated Components",
  "A07": "Identification and Authentication Failures",
  "A08": "Software and Data Integrity Failures",
  "A09": "Security Logging and Monitoring Failures",
  "A10": "Server-Side Request Forgery"
};

// Helper function to get full OWASP category name
export const getOwaspCategoryName = (code) => {
  return OWASP_CATEGORIES[code] ? `${code}: ${OWASP_CATEGORIES[code]}` : code;
};

// Helper function to format scanner names
export const formatScannerName = (scanner) => {
  const formattedNames = {
    "zero_day": "ML Pattern Detector (experimental)",
    "business_logic": "Business Logic (AI)",
    "llm_security": "LLM Security (AI)",
    "auth_scanner": "Auth Scanner (AI)",
    "npm_audit": "NPM Audit",
    "pip_audit": "Pip Audit",
    "cargo_audit": "Cargo Audit",
    "BrowserCrawl": "Browser crawl",
    "ClientXss": "Script proof in the browser"
  };

  return formattedNames[scanner] || scanner.split('_').map(word =>
    word.charAt(0).toUpperCase() + word.slice(1)
  ).join(' ');
};

// Helper function to truncate text
export const truncateText = (text, maxLength) => {
  if (!text) return "";
  return text.length > maxLength ? text.substring(0, maxLength) + "..." : text;
};
