import { NavLink } from "react-router-dom";
import {
  AlertTriangle,
  BarChart3,
  Bell,
  Brain,
  Cpu,
  FileText,
  FolderKanban,
  LayoutDashboard,
  LogOut,
  Radio,
  Shield,
  ShieldAlert,
  Users,
} from "lucide-react";
import { useAuth } from "../context/authContext";

interface NavItem {
  link: string;
  label: string;
  icon: React.ReactNode;
  roles?: string[];
  end?: boolean;
}

interface NavGroup {
  title: string;
  items: NavItem[];
}

export default function Sidebar() {
  const { user, logout } = useAuth();
  const userRoles: string[] =
    user?.roles?.map((r: { role_name: string }) => r.role_name) || ["Security Analyst"];
  const primaryRole = userRoles[0] || "Security Analyst";

  const groups: NavGroup[] = [
    {
      title: "Overview",
      items: [
        { link: "/dashboard", label: "Dashboard", icon: <LayoutDashboard size={18} />, end: true },
        { link: "/monitoring", label: "Network Stream", icon: <Radio size={18} /> },
      ],
    },
    {
      title: "Detection & AI",
      items: [
        { link: "/anomaly-detection", label: "Anomaly Detection", icon: <Cpu size={18} /> },
        {
          link: "/ai-detection",
          label: "AI Detection",
          icon: <Brain size={18} />,
          roles: ["Administrator", "Team Lead", "Security Analyst"],
        },
        { link: "/intrusion-monitoring", label: "Intrusion Monitoring", icon: <AlertTriangle size={18} /> },
        { link: "/threats", label: "Threat Analytics", icon: <ShieldAlert size={18} /> },
      ],
    },
    {
      title: "Response & Reports",
      items: [
        { link: "/alert-management", label: "Alert Management", icon: <Bell size={18} /> },
        { link: "/analytics-dashboard", label: "Analytics Dashboard", icon: <BarChart3 size={18} /> },
      ],
    },
    {
      title: "Operations",
      items: [
        { link: "/teams", label: "Team Management", icon: <FolderKanban size={18} /> },
        {
          link: "/users",
          label: "User Administration",
          icon: <Users size={18} />,
          roles: ["Administrator"],
        },
        {
          link: "/audit-logs",
          label: "Audit Logs",
          icon: <FileText size={18} />,
          roles: ["Administrator", "Team Lead", "Security Analyst"],
        },
      ],
    },
  ];

  const isAllowed = (roles?: string[]) => {
    if (!roles) return true;
    return roles.some((role) => userRoles.includes(role));
  };

  return (
    <aside className="flex flex-col justify-between w-64 shrink-0 sticky top-0 h-screen bg-surface border-r border-border p-4 gap-4 overflow-y-auto">
      <div className="flex flex-col gap-5">
        {/* Brand & Active Operator Badge */}
        <div className="px-3.5 py-3 rounded-xl bg-background/70 border border-border/80">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-primary font-heading font-bold text-sm tracking-wide">
              <Shield size={18} />
              <span>NetShield AI</span>
            </div>
            <span className="h-2 w-2 rounded-full bg-success shrink-0" title="System Online" />
          </div>
          <p className="text-[11px] font-mono text-muted mt-1.5 truncate">
            {user?.email || "SOC Operator"}
          </p>
          <span className="inline-block mt-2 px-2 py-0.5 rounded-md text-[10px] font-mono font-medium bg-primary/10 text-primary border border-primary/20">
            {primaryRole}
          </span>
        </div>

        {/* Grouped Navigation */}
        <nav className="flex flex-col gap-4" aria-label="Primary Navigation">
          {groups.map((group) => {
            const visibleItems = group.items.filter((item) => isAllowed(item.roles));
            if (visibleItems.length === 0) return null;

            return (
              <div key={group.title} className="flex flex-col gap-1">
                <p className="px-3 pb-1 text-[10px] font-mono font-semibold uppercase tracking-wider text-muted/80">
                  {group.title}
                </p>
                {visibleItems.map((tab) => (
                  <NavLink
                    key={tab.link}
                    to={tab.link}
                    end={tab.end}
                    className={({ isActive }) =>
                      `flex items-center gap-3 px-3 py-2 rounded-lg text-[13px] font-medium transition-all duration-150 ${isActive
                        ? "text-primary bg-background border border-primary/30 shadow-sm"
                        : "text-text hover:bg-background/70 hover:text-text-h border border-transparent"
                      }`
                    }
                  >
                    {({ isActive }) => (
                      <>
                        <span className={`shrink-0 ${isActive ? "text-primary" : "text-muted"}`}>
                          {tab.icon}
                        </span>
                        <span className="truncate">{tab.label}</span>
                      </>
                    )}
                  </NavLink>
                ))}
              </div>
            );
          })}
        </nav>
      </div>

      <div className="pt-3 border-t border-border">
        <button
          onClick={logout}
          className="w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-[13px] font-medium text-danger hover:bg-danger/10 transition-colors cursor-pointer"
        >
          <LogOut size={18} className="shrink-0" />
          <span>Terminate Session</span>
        </button>
      </div>
    </aside>
  );
}