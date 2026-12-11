"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { ReactNode, useEffect, useRef } from "react";

const sections = [
  { path: "/", label: "Overview" },
  { path: "/events", label: "Log management" },
  { path: "/alerts", label: "Alert queue" },
  { path: "/incidents", label: "Incidents" },
  { path: "/intelligence", label: "Threat intelligence" },
  { path: "/reports", label: "Reports" },
  { path: "/audit", label: "Security audit", adminOnly: true },
];

export default function WorkspaceShell({
  admin, account, children,
}: { admin: boolean; account: ReactNode; children: ReactNode }) {
  const path = usePathname();
  const content = useRef<HTMLElement>(null);
  const active = sections.find((section) => path === section.path ||
    (section.path !== "/" && path.startsWith(section.path + "/")));

  useEffect(() => {
    document.title = `${active?.label ?? "Workspace"} | ThreatLens`;
    content.current?.focus({ preventScroll: true });
  }, [path, active]);

  return <div className="shell">
    <a className="skip" href="#main-content">Skip to main content</a>
    <aside className="sidebar">
      <Link href="/" className="wordmark"><span className="mark" aria-hidden="true" />ThreatLens</Link>
      <nav aria-label="Workspace">
        {sections.filter((section) => admin || !section.adminOnly).map((section) =>
          <Link key={section.path} href={section.path}
            aria-current={section === active ? (path === section.path ? "page" : "location") : undefined}>
            {section.label}
          </Link>
        )}
      </nav>
    </aside>
    <div className="workspace-body">
      {account}
      <main id="main-content" ref={content} tabIndex={-1}>{children}</main>
    </div>
  </div>;
}
