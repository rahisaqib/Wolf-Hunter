"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { AssetsIcon, SettingsIcon, TasksIcon } from "./icons";

const ITEMS = [
  { href: "/", label: "Tasks", icon: TasksIcon, isActive: (path: string) => path === "/" || path.startsWith("/tasks") },
  { href: "/assets", label: "Assets", icon: AssetsIcon, isActive: (path: string) => path.startsWith("/assets") },
  { href: "/settings", label: "Settings", icon: SettingsIcon, isActive: (path: string) => path.startsWith("/settings") },
];

export function Nav() {
  const pathname = usePathname() ?? "/";
  return (
    <nav className="nav" aria-label="Primary">
      {ITEMS.map((item) => {
        const Icon = item.icon;
        const active = item.isActive(pathname);
        return (
          <Link
            key={item.href}
            href={item.href}
            className="nav-link"
            aria-current={active ? "page" : undefined}
          >
            <Icon />
            <span>{item.label}</span>
          </Link>
        );
      })}
    </nav>
  );
}
