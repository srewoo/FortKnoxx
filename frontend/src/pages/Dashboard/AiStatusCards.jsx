import AiAnalysisCard from "./AiAnalysisCard";
import BusinessLogicCard from "./BusinessLogicCard";
import LlmSecurityCard from "./LlmSecurityCard";

export default function AiStatusCards({ aiStatus }) {
  return (
    <>
      {/* AI-Powered Security Analysis Status */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <AiAnalysisCard aiStatus={aiStatus} />

        <BusinessLogicCard aiStatus={aiStatus} />

        <LlmSecurityCard aiStatus={aiStatus} />
      </div>
    </>
  );
}
