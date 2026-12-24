import { type ReactNode } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ErrorBoundary } from '@/components/error-boundary';
import { Toaster } from '@/components/ui/toaster';
import { TooltipProvider } from '@/components/ui/tooltip';
import NotFound from '@/pages/not-found';
import Overview from '@/pages/overview';
import Programs from '@/pages/programs';
import Accounts from '@/pages/accounts';
import Transactions from '@/pages/transactions';
import AsciiStudio from '@/pages/ascii-studio';
import Signing from '@/pages/signing';
import Standards from '@/pages/standards';
import Observatory from '@/pages/observatory';
import About from '@/pages/about';
import Docs from '@/pages/docs';
import Watch from '@/pages/watch';
import { WatchProvider } from '@/context/watch-context';
import { Shell } from '@/components/shell';
import { ScanProvider } from '@/context/scan-context';
import { Route, Switch, useLocation, Router as WouterRouter } from 'wouter';

const queryClient = new QueryClient({ defaultOptions: { queries: { refetchOnWindowFocus: false, retry: 1 } } });

function Router() {
  return (
    <Shell>
      <RoutedErrorBoundary>
        <Switch>
          <Route path="/" component={Overview} />
          <Route path="/programs" component={Programs} />
          <Route path="/accounts" component={Accounts} />
          <Route path="/transactions" component={Transactions} />
          <Route path="/ascii" component={AsciiStudio} />
          <Route path="/standards" component={Standards} />
          <Route path="/observatory" component={Observatory} />
          <Route path="/signing" component={Signing} />
          <Route path="/watch" component={Watch} />
          <Route path="/about" component={About} />
          <Route path="/docs" component={Docs} />
          <Route component={NotFound} />
        </Switch>
      </RoutedErrorBoundary>
    </Shell>
  );
}

function RoutedErrorBoundary({ children }: { children: ReactNode }) {
  const [location] = useLocation();
  return <ErrorBoundary resetKey={location}>{children}</ErrorBoundary>;
}

function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <TooltipProvider>
        <ScanProvider>
          <WatchProvider>
            <WouterRouter base={import.meta.env.BASE_URL.replace(/\/$/, '')}>
              <Router />
            </WouterRouter>
          </WatchProvider>
        </ScanProvider>
        <Toaster />
      </TooltipProvider>
    </QueryClientProvider>
  );
}

export default App;
