import type { Metadata } from "next";
import type { ReactNode } from "react";
import { Nav } from "@/components/nav";
import { ServerStatus } from "@/components/server-status";
import "./globals.css";

export const metadata: Metadata = {
  title: "Wolf Hunter — agent platform",
  description:
    "Autonomous penetration-testing console: planner, workers, findings and captured evidence.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>
        <a className="skip-link" href="#main">
          Skip to content
        </a>
        <div className="shell">
          <aside className="sidebar">
            <div className="brand">
              <span className="brand-mark" aria-hidden="true">
                W
              </span>
              <span className="brand-text">
                <span className="brand-name">Wolf Hunter</span>
                <span className="brand-sub">agent platform</span>
              </span>
            </div>
            <Nav />
            <div className="sidebar-foot">
              <ServerStatus />
            </div>
          </aside>
          <main id="main" className="main">
            {children}
          </main>
        </div>
      </body>
    </html>
  );
}
