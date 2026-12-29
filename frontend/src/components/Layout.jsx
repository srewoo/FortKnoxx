import { Link } from "react-router-dom";
import { HelpCircle, Settings } from "lucide-react";
import AccountMenu from "@/components/AccountMenu";
import ReviewsLink from "@/components/dismissal/ReviewsLink";
import { Can } from "@/lib/auth";

export default function Layout({ children }) {
  return (
    <div className="min-h-screen bg-background">
      <header className="border-b sticky top-0 bg-background/95 backdrop-blur supports-[backdrop-filter]:bg-background/60 z-50">
        <div className="container mx-auto px-4 py-3 sm:px-6 sm:py-4">
          <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2">
            <Link to="/" className="flex items-center gap-2" data-testid="logo-link">
              <img src="/fortKnoxx.png" alt="FortKnoxx Logo" className="h-10 w-10 md:h-16 md:w-16" />
              <span className="flex items-baseline gap-1">
                <span className="text-2xl font-bold md:text-[35px] md:leading-normal">FortKnoxx</span>
                <span className="hidden text-2xl italic font-normal xl:inline">- Security Intelligence Platform</span>
              </span>
            </Link>
            <nav aria-label="Main" className="flex flex-wrap items-center gap-x-5 gap-y-1 md:gap-x-6 [&>a]:min-h-8 [&>a]:inline-flex [&>a]:items-center">
              <Link to="/" className="text-sm font-medium hover:text-primary transition-colors" data-testid="nav-dashboard">
                Dashboard
              </Link>
              <Can permission="repo:create">
                <Link to="/add-repository" className="text-sm font-medium hover:text-primary transition-colors" data-testid="nav-add-repo">
                  Add Repository
                </Link>
              </Can>
              <ReviewsLink />
              <Link to="/help" className="text-sm font-medium hover:text-primary transition-colors flex items-center gap-1" data-testid="nav-help">
                <HelpCircle className="h-5 w-5" />
                Help
              </Link>
              <Can permission="settings:view">
                <Link to="/settings" className="text-sm font-medium hover:text-primary transition-colors flex items-center gap-1" data-testid="nav-settings">
                  <Settings className="h-5 w-5" aria-hidden="true" />
                  Settings
                </Link>
              </Can>
              <AccountMenu />
            </nav>
          </div>
        </div>
      </header>
      <main className="container mx-auto px-4 py-6 sm:px-6 sm:py-8">
        {children}
      </main>
    </div>
  );
}
