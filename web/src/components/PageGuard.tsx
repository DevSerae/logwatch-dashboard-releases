import { Component, type ErrorInfo, type ReactNode } from 'react';
import { Button } from '@fluentui/react-components';

/** Catches a render crash in one page so the shell stays up: shows what broke and a retry, instead of a blank window. */
export class PageGuard extends Component<{ children: ReactNode; at: string }, { err: Error | null }> {
  state = { err: null as Error | null };
  static getDerivedStateFromError(err: Error) { return { err }; }
  componentDidCatch(err: Error, info: ErrorInfo) { console.error('[page] render failed', err, info.componentStack); }
  componentDidUpdate(prev: { at: string }) { if (prev.at !== this.props.at && this.state.err) this.setState({ err: null }); }
  render() {
    if (!this.state.err) return this.props.children;
    return (
      <div className="msg-err page-crash" role="alert">
        <b>This page hit an error and couldn't be shown.</b>
        <div className="muted">{String(this.state.err.message || this.state.err)}</div>
        <div className="set-actions">
          <Button appearance="primary" onClick={() => this.setState({ err: null })}>Try again</Button>
          <Button onClick={() => location.reload()}>Reload page</Button>
        </div>
      </div>
    );
  }
}
