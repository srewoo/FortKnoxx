import { Link } from "react-router-dom";
import { FileCode, HelpCircle, Settings } from "lucide-react";
import { Can } from "@/lib/auth";

export default function Layout({ children }) {
  return (
    <div className="min-h-screen bg-background">
      <header className="border-b sticky top-0 bg-background/95 backdrop-blur supports-[backdrop-filter]:bg-background/60 z-50">
        <div className="container mx-auto px-6 py-4">
          <div className="flex items-center justify-between">
            <Link to="/" className="flex items-center gap-2" data-testid="logo-link">
              <img src="/fortKnoxx.png" alt="FortKnoxx Logo" className="h-13 w-13" style={{ height: '64px', width: '64px' }} />
              <span className="flex items-baseline gap-1">
                <span className="font-bold" style={{ fontSize: '35px' }}>FortKnoxx</span>
                <span className="italic font-normal" style={{ fontSize: '24px' }}>- Security Intelligence Platform</span>
              </span>
            </Link>
            <nav className="flex items-center gap-6">
              <Link to="/" className="text-sm font-medium hover:text-primary transition-colors" data-testid="nav-dashboard">
                Dashboard
              </Link>
              <Can permission="repo:create">
                <Link to="/add-repository" className="text-sm font-medium hover:text-primary transition-colors" data-testid="nav-add-repo">
                  Add Repository
                </Link>
              </Can>
              <a href="/help.html" target="_blank" rel="noopener noreferrer" className="text-sm font-medium hover:text-primary transition-colors flex items-center gap-1" data-testid="nav-help">
                <HelpCircle className="h-5 w-5" />
                Help
              </a>
              <a href={`${process.env.REACT_APP_BACKEND_URL}/docs`} target="_blank" rel="noopener noreferrer" className="text-sm font-medium hover:text-primary transition-colors flex items-center gap-1" data-testid="nav-api-docs">
                <FileCode className="h-5 w-5" />
                API Docs
              </a>
              <Can permission="settings:view">
                <Link to="/settings" className="text-sm font-medium hover:text-primary transition-colors" data-testid="nav-settings">
                  <Settings className="h-5 w-5" />
                </Link>
              </Can>
            </nav>
          </div>
        </div>
      </header>
      <main className="container mx-auto px-6 py-8">
        {children}
      </main>
    </div>
  );
}
