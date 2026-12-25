import { Switch, Route, useLocation } from "wouter";
import { useEffect } from "react";
import { queryClient, setTokenGetter, setRefreshHandler, setLogoutHandler } from "./lib/queryClient";
import { QueryClientProvider } from "@tanstack/react-query";
import { Toaster } from "@/components/ui/toaster";
import { TooltipProvider } from "@/components/ui/tooltip";
import { AuthProvider, useAuth } from "@/lib/auth";
import { DashboardHeader } from "@/components/dashboard-header";
import { AnimatedBackground } from "@/components/animated-background";
import { ErrorBoundary } from "@/components/error-boundary";
import Pentest from "@/pages/pentest";
import LogAnalysis from "@/pages/log-analysis";
import CVEClassifier from "@/pages/cve-classifier";
import MissionView from "@/pages/mission-view";
import GNSSDrone from "@/pages/gnss-drone";
import Compliance from "@/pages/compliance";
import Login from "@/pages/login";
import Retired from "@/pages/retired";
import NotFound from "@/pages/not-found";
import { RETIRED } from "@/lib/views";

function ProtectedRoute({ component: Component }: { component: () => JSX.Element }) {
  const { isAuthenticated, isLoading } = useAuth();
  const [, setLocation] = useLocation();

  useEffect(() => {
    if (!isLoading && !isAuthenticated) {
      setLocation("/login");
    }
  }, [isAuthenticated, isLoading, setLocation]);

  if (isLoading) {
    return (
      <div className="flex items-center justify-center min-h-[60vh]">
        <div className="h-8 w-8 border-2 border-primary border-t-transparent rounded-full animate-spin" />
      </div>
    );
  }

  if (!isAuthenticated) {
    return null;
  }

  return <Component />;
}

function Router() {
  return (
    <Switch>
      <Route path="/login" component={Login} />
      <Route path="/pentest">{() => <ProtectedRoute component={Pentest} />}</Route>
      <Route path="/log-analysis">{() => <ProtectedRoute component={LogAnalysis} />}</Route>
      <Route path="/cve-classifier">{() => <ProtectedRoute component={CVEClassifier} />}</Route>
      <Route path="/mission-view">{() => <ProtectedRoute component={MissionView} />}</Route>
      <Route path="/gnss-drone">{() => <ProtectedRoute component={GNSSDrone} />}</Route>
      <Route path="/compliance">{() => <ProtectedRoute component={Compliance} />}</Route>
      {Object.keys(RETIRED).map((path) => (
        <Route key={path} path={path}>{() => <ProtectedRoute component={Retired} />}</Route>
      ))}
      <Route component={NotFound} />
    </Switch>
  );
}

function AuthenticatedLayout() {
  const { isAuthenticated, isLoading } = useAuth();
  const [location] = useLocation();
  const isLoginPage = location === "/login";
  const showChrome = isAuthenticated && !isLoginPage;

  return (
    <div className="min-h-screen bg-background cyber-grid-bg relative">
      <AnimatedBackground />
      <div className="fixed inset-0 z-0 pointer-events-none dark:bg-gradient-to-b dark:from-[rgba(0,230,255,0.02)] dark:via-transparent dark:to-[rgba(255,0,180,0.02)]" />
      <div className="relative z-10">
        {showChrome && (
          <ErrorBoundary resetKey={location}>
            <DashboardHeader />
          </ErrorBoundary>
        )}
        <main className="flex-1">
          <ErrorBoundary resetKey={location}>
            <Router />
          </ErrorBoundary>
        </main>
      </div>
    </div>
  );
}

function TokenSync() {
  const { getAccessToken, refreshAccessToken, logout } = useAuth();
  const [, setLocation] = useLocation();
  useEffect(() => {
    setTokenGetter(getAccessToken);
    setRefreshHandler(refreshAccessToken);
    setLogoutHandler(() => {
      logout();
      setLocation("/login");
    });
  }, [getAccessToken, refreshAccessToken, logout, setLocation]);
  return null;
}

function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <TooltipProvider>
        <AuthProvider>
          <TokenSync />
          <AuthenticatedLayout />
        </AuthProvider>
        <Toaster />
      </TooltipProvider>
    </QueryClientProvider>
  );
}

export default App;
