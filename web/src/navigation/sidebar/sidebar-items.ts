// Hermite sidebar navigation: the full feature surface, with beginner-friendly labels.
import {
  Activity,
  Ban,
  BellRing,
  Bot,
  Brain,
  Bug,
  ClipboardList,
  FolderOpen,
  FolderSync,
  Globe,
  LayoutDashboard,
  type LucideIcon,
  MessageSquare,
  Network,
  Plug,
  Radio,
  ScrollText,
  Send,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Target,
  Terminal,
  Wrench,
} from "lucide-react";

import { t } from "@/i18n";

export type NavBadge = "new" | "soon";

export interface NavSubItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

interface NavItemBase {
  id: string;
  title: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

export interface NavMainLinkItem extends NavItemBase {
  url: string;
  subItems?: never;
}

export interface NavMainParentItem extends NavItemBase {
  subItems: NavSubItem[];
}

export type NavMainItem = NavMainLinkItem | NavMainParentItem;

export interface NavGroup {
  id: number;
  label?: string;
  items: NavMainItem[];
}

export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    label: t("Overview"),
    items: [
      { id: "dashboard", title: t("Dashboard"), url: "/dashboard", icon: LayoutDashboard },
      { id: "chat", title: t("Ask Hermite"), url: "/chat", icon: MessageSquare },
    ],
  },
  {
    id: 2,
    label: t("Scope & scans"),
    items: [
      { id: "domains", title: t("Websites"), url: "/domains", icon: ShieldCheck },
      { id: "tasks", title: t("Scans"), url: "/function/tasks", icon: Target },
      { id: "findings", title: t("Issues"), url: "/function/findings", icon: Bug },
      { id: "assets", title: t("Assets"), url: "/function/assets", icon: Network },
      { id: "sync", title: t("Asset sync"), url: "/function/sync", icon: FolderSync },
      { id: "workspace", title: t("Workspace"), url: "/function/workspace", icon: FolderOpen },
    ],
  },
  {
    id: 3,
    label: t("Evidence"),
    items: [
      { id: "traffic", title: t("Live traffic"), url: "/function/traffic", icon: Activity },
      { id: "browser", title: t("Live browser"), url: "/function/browser", icon: Globe },
      { id: "commands", title: t("Command history"), url: "/function/commands", icon: Terminal },
      { id: "llm-records", title: t("AI run logs"), url: "/function/llm-records", icon: Radio },
    ],
  },
  {
    id: 4,
    label: t("AI & tools"),
    items: [
      { id: "llm", title: t("AI provider"), url: "/system/llm", icon: Brain },
      { id: "agents", title: t("Agents"), url: "/system/agents", icon: Bot },
      { id: "skills", title: t("Skills"), url: "/system/skills", icon: Sparkles },
      { id: "tools", title: t("Tools"), url: "/system/tools", icon: Wrench },
      { id: "mcp", title: t("MCP servers"), url: "/system/mcp", icon: Plug },
    ],
  },
  {
    id: 5,
    label: t("Guardrails"),
    items: [
      { id: "intercept", title: t("Scan rules"), url: "/system/intercept", icon: ShieldAlert },
      { id: "asset-intercept", title: t("Blocked targets"), url: "/system/intercept/assets", icon: Ban },
      { id: "approvals", title: t("Approvals"), url: "/system/intercept/approvals", icon: ClipboardList },
    ],
  },
  {
    id: 6,
    label: t("Administration"),
    items: [
      { id: "notify", title: t("Alerts"), url: "/system/notify", icon: BellRing },
      { id: "chat-bridge", title: t("Chat bot"), url: "/system/chat-bridge", icon: Send },
      { id: "logs", title: t("Server logs"), url: "/system/logs", icon: ScrollText },
      { id: "settings", title: t("Settings"), url: "/system/settings", icon: Settings2 },
    ],
  },
];
