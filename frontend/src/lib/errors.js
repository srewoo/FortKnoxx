
// Helper function to extract error message from API response
export const getErrorMessage = (error) => {
  const detail = error.response?.data?.detail;
  if (!detail) return error.message || "An error occurred";
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    // Pydantic validation errors are arrays of objects with {type, loc, msg}
    return detail.map(e => e.msg || JSON.stringify(e)).join(", ");
  }
  if (typeof detail === "object") return detail.message || detail.msg || JSON.stringify(detail);
  return String(detail);
};
