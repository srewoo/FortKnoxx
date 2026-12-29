import TokensCard from "@/pages/SettingsPage/TokensCard";
import { EmptyState } from "@/components/states/PageState";
import { useAuth } from "@/lib/auth";

// The roles whose every permission is also the key's: an auditor may export reports, a developer may not.
const MAY_ISSUE = {
  admin: ["auditor", "developer", "security_lead", "admin"],
  security_lead: ["auditor", "developer", "security_lead"],
  developer: ["developer"],
  auditor: ["auditor"],
};

export default function MyTokens() {
  const { role, user } = useAuth();
  if (!user) {
    return <EmptyState title="No personal tokens here">Sign in with single sign-on to issue your own tokens.</EmptyState>;
  }
  return (
    <div className="max-w-4xl mx-auto">
      <TokensCard
        endpoint="/me/tokens"
        title="My tokens"
        description="For your own scripts and agents. A token never has more access than you, and stops working if your access is removed or you have not signed in for 30 days."
        roles={MAY_ISSUE[role] ?? []}
      />
    </div>
  );
}
