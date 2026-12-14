import { Component } from 'react';

export default class ErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, errorMessage: '' };
  }

  static getDerivedStateFromError(error) {
    return {
      hasError: true,
      errorMessage: error?.message || 'Unexpected rendering error.',
    };
  }

  componentDidCatch(error, info) {
    if (typeof this.props.onError === 'function') {
      this.props.onError(error, info);
    }
  }

  handleReset = () => {
    this.setState({ hasError: false, errorMessage: '' });
  };

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-base bg-cyber-grid flex items-center justify-center p-6">
          <div
            role="alert"
            className="w-full max-w-lg bg-surface/95 border border-danger/50 rounded-2xl p-6 space-y-4 shadow-dangerGlow font-mono"
          >
            <div className="flex items-center justify-between border-b border-border pb-3">
              <span className="text-xs uppercase tracking-widest text-danger">
                [ERR_UI_RUNTIME // CRASH_CONTAINED]
              </span>
              <span className="h-2.5 w-2.5 rounded-full bg-danger animate-pulse" />
            </div>
            <h1 className="text-lg font-bold text-ink">Module Render Interrupted</h1>
            <p className="text-xs text-muted bg-base/80 border border-border rounded-lg p-3 break-words">
              {this.state.errorMessage}
            </p>
            <div className="flex flex-wrap gap-3 pt-1">
              <button
                type="button"
                onClick={this.handleReset}
                className="bg-brand hover:bg-brand/90 text-[#030806] font-bold px-4 py-2 rounded-lg text-xs shadow-glow"
              >
                Try Again
              </button>
              <a
                href="/"
                className="px-4 py-2 rounded-lg border border-border text-xs text-muted hover:text-ink hover:border-brand/40"
              >
                Return Home
              </a>
            </div>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
