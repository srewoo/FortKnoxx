import { Link, useParams } from "react-router-dom";
import { EmptyState, LoadingState } from "@/components/states/PageState";
import { useAuth } from "@/lib/auth";
import { sectionsFor } from "./sections";
import useSettings from "./useSettings";

const linkClass = (isOpen) =>
  `inline-flex min-h-8 items-center px-3 text-sm font-medium border-b-2 -mb-px ${isOpen ? "border-primary" : "border-transparent text-muted-foreground hover:text-foreground"}`;

const SettingsPage = () => {
  const { section } = useParams();
  const { can } = useAuth();
  const settings = useSettings();

  if (settings.loading) return <LoadingState label="Loading settings" />;

  const allowed = sectionsFor(can);
  const shown = section ? allowed.filter((s) => s.id === section) : allowed;
  return (
    <div className="space-y-8 max-w-4xl mx-auto">
      <div>
        <h1 className="text-4xl font-bold" data-testid="settings-title">Settings</h1>
        <p className="text-muted-foreground mt-2">Configure API keys and view scanner status</p>
      </div>

      <nav aria-label="Parts of settings" className="flex flex-wrap gap-1 border-b" data-testid="settings-sections">
        <Link to="/settings" className={linkClass(!section)} aria-current={section ? undefined : "page"}>All</Link>
        {allowed.map((s) => (
          <Link key={s.id} to={`/settings/${s.id}`} className={linkClass(section === s.id)} aria-current={section === s.id ? "page" : undefined} data-testid={`settings-section-${s.id}`}>
            {s.label}
          </Link>
        ))}
      </nav>

      {shown.length === 0 && (
        <EmptyState title="No such part of settings">It does not exist, or your role may not open it.</EmptyState>
      )}
      {shown.map((s) => (
        <section key={s.id} className="space-y-8" aria-label={s.label} data-testid={`settings-part-${s.id}`}>
          <s.Component s={settings} />
        </section>
      ))}
    </div>
  );
};

export default SettingsPage;
