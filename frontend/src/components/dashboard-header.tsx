import { Link, useLocation } from "wouter";
import { useCallback } from "react";
import { FileText, Shield, LogOut, Bell, Target, Satellite, ClipboardCheck } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { ThemeToggle } from "./theme-toggle";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import {
  NavigationMenu,
  NavigationMenuList,
  NavigationMenuItem,
  NavigationMenuTrigger,
  NavigationMenuContent,
} from "@/components/ui/navigation-menu";
import { cn } from "@/lib/utils";
import { useAuth } from "@/lib/auth";
import { HOME } from "@/lib/views";
import mythosLogo from "@/assets/mythos-icon-color_1771007289183.png";

interface NavDropdownItem {
  label: string;
  href: string;
  icon: typeof Shield;
  description: string;
}

interface NavGroup {
  groupLabel: string;
  items: NavDropdownItem[];
}

const navGroups: NavGroup[] = [
  {
    groupLabel: "Intelligence",
    items: [
      { label: "Mission View", href: "/mission-view", icon: Target, description: "Executive risk heatmaps and ROI analysis" },
      { label: "Log Analysis", href: "/log-analysis", icon: FileText, description: "What the engine finds in a log you give it" },
    ],
  },
  {
    groupLabel: "Attack Surface",
    items: [
      { label: "Pentest", href: "/pentest", icon: Shield, description: "Penetration testing and scan management" },
      { label: "CVE Classifier", href: "/cve-classifier", icon: Shield, description: "CVSS scoring and vulnerability classification" },
    ],
  },
  {
    groupLabel: "Infrastructure",
    items: [
      { label: "GNSS & Drone", href: "/gnss-drone", icon: Satellite, description: "GNSS threat monitoring and drone fleet security" },
      { label: "Compliance", href: "/compliance", icon: ClipboardCheck, description: "Framework coverage and regulatory compliance" },
    ],
  },
];

function isGroupActive(group: NavGroup, location: string): boolean {
  return group.items.some(
    (item) => location === item.href || (item.href !== "/" && location.startsWith(item.href))
  );
}

const roleBadgeColors: Record<string, string> = {
  admin: "bg-destructive/20 text-destructive",
  analyst: "bg-primary/20 text-primary",
  viewer: "bg-muted text-muted-foreground",
};

export function DashboardHeader() {
  const [location, setLocation] = useLocation();
  const { user, logout } = useAuth();

  const navigate = useCallback((href: string) => {
    setLocation(href);
  }, [setLocation]);

  const handleLogout = useCallback(() => {
    logout();
    setLocation("/login");
  }, [logout, setLocation]);

  const userInitials = user
    ? (user.username.substring(0, 2).toUpperCase())
    : "??";

  return (
    <header className="sticky top-0 z-50 w-full bg-card dark:bg-[rgba(2,8,25,0.95)] border-b dark:border-b-[rgba(0,230,255,0.25)] dark:shadow-[0_2px_20px_rgba(0,230,255,0.08)]" data-testid="dashboard-header">
      <div className="flex items-center justify-between gap-4 px-4 py-2">
        <div className="flex items-center gap-6">
          <Link href={HOME} className="flex items-center gap-2" data-testid="link-home">
            <img src={mythosLogo} alt="Mythos AI" className="h-8 w-8 rounded-md" />
            <span className="text-lg font-semibold tracking-tight dark:neon-text">
              Athena <span className="text-primary">AI</span>
            </span>
          </Link>

          <nav className="hidden md:flex items-center gap-1">
            <NavigationMenu>
              <NavigationMenuList>
                {navGroups.map((group) => {
                  const groupActive = isGroupActive(group, location);
                  return (
                    <NavigationMenuItem key={group.groupLabel}>
                      <NavigationMenuTrigger
                        className={cn(
                          "text-xs font-medium h-8",
                          groupActive && "text-primary bg-secondary"
                        )}
                        data-testid={`nav-group-${group.groupLabel.toLowerCase().replace(/\s+/g, "-")}`}
                      >
                        {group.groupLabel}
                      </NavigationMenuTrigger>
                      <NavigationMenuContent>
                        <ul className="grid w-[320px] gap-1 p-2">
                          {group.items.map((item) => {
                            const isActive = location === item.href || (item.href !== "/" && location.startsWith(item.href));
                            const Icon = item.icon;
                            return (
                              <li key={item.href}>
                                <a
                                  href={item.href}
                                  onClick={(e) => {
                                    e.preventDefault();
                                    navigate(item.href);
                                  }}
                                  className={cn(
                                    "flex items-start gap-3 rounded-md p-3 transition-colors hover-elevate cursor-pointer",
                                    isActive && "bg-secondary text-primary"
                                  )}
                                  data-testid={`nav-${item.label.toLowerCase().replace(/\s+/g, "-")}`}
                                >
                                  <Icon className="h-5 w-5 mt-0.5 shrink-0" />
                                  <div className="flex flex-col gap-0.5">
                                    <span className="text-sm font-medium leading-none">{item.label}</span>
                                    <span className="text-xs text-muted-foreground leading-snug">{item.description}</span>
                                  </div>
                                </a>
                              </li>
                            );
                          })}
                        </ul>
                      </NavigationMenuContent>
                    </NavigationMenuItem>
                  );
                })}
              </NavigationMenuList>
            </NavigationMenu>
          </nav>
        </div>

        <div className="flex items-center gap-2">
          <ThemeToggle />

          <Popover>
            <PopoverTrigger asChild>
              <Button variant="ghost" size="icon" aria-label="Notifications" data-testid="button-notifications">
                <Bell className="h-4 w-4" />
              </Button>
            </PopoverTrigger>
            <PopoverContent className="w-80 p-0" align="end" data-testid="popover-notifications">
              {/* No route serves notifications: what is not recorded is not shown. */}
              <p className="px-4 py-3 text-sm text-muted-foreground" data-testid="text-no-notifications">
                No notifications are recorded here.
              </p>
            </PopoverContent>
          </Popover>

          <Button
            variant="outline"
            size="sm"
            className="gap-1.5 text-xs"
            onClick={handleLogout}
            data-testid="button-logout"
          >
            <LogOut className="h-3.5 w-3.5" />
            Logout
          </Button>

          <div className="flex items-center gap-2">
            <Avatar className="h-8 w-8" data-testid="avatar-user">
              <AvatarFallback className="bg-primary/20 text-xs font-medium">{userInitials}</AvatarFallback>
            </Avatar>
            {user && (
              <div className="hidden lg:flex flex-col">
                <span className="text-xs font-medium leading-none" data-testid="text-username">{user.username}</span>
                <Badge
                  variant="secondary"
                  className={cn("text-[9px] px-1 py-0 mt-0.5 w-fit no-default-hover-elevate no-default-active-elevate", roleBadgeColors[user.role])}
                  data-testid="badge-role"
                >
                  {user.role}
                </Badge>
              </div>
            )}
          </div>
        </div>
      </div>
    </header>
  );
}
