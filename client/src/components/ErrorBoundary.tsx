import { Component, type ReactNode } from 'react';
import { AlertCircle } from 'lucide-react';
import { Button } from '@/components/ui/button';
import i18n from '@/i18n';

interface Props {
  children: ReactNode;
}

interface State {
  hasError: boolean;
  error: Error | null;
}

export default class ErrorBoundary extends Component<Props, State> {
  constructor(props: Props) {
    super(props);
    this.state = { hasError: false, error: null };
  }

  static getDerivedStateFromError(error: Error) {
    return { hasError: true, error };
  }

  componentDidCatch(error: Error, info: React.ErrorInfo) {
    console.error('React Error Boundary caught:', error, info);
  }

  render() {
    if (this.state.hasError) {
      return (
        // Same look as ErrorState (a card with the alert icon and one primary
        // action), but self-contained: this renders when React itself failed.
        <div className="flex min-h-screen items-center justify-center bg-background p-8 text-foreground">
          <div role="alert" className="flex max-w-md flex-col items-center gap-4 rounded-xl border bg-card p-6 text-center text-card-foreground">
            <AlertCircle className="size-8 text-muted-foreground" aria-hidden="true" />
            <h1 className="text-base font-semibold">{i18n.t('errorBoundary.title', { ns: 'common' })}</h1>
            <p className="text-sm text-muted-foreground">
              {this.state.error?.message || i18n.t('errorBoundary.unexpectedError', { ns: 'common' })}
            </p>
            <Button onClick={() => window.location.reload()}>{i18n.t('errorBoundary.reload', { ns: 'common' })}</Button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
