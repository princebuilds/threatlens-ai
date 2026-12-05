import { Component, type ErrorInfo, type ReactNode } from "react";

interface ErrorBoundaryProps {
  children: ReactNode;
  onReset?: () => void;
}

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = { hasError: false, message: "" };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      hasError: true,
      message: error.message || "Unexpected rendering error.",
    };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error("UI ErrorBoundary caught error:", error.message, info.componentStack);
  }

  private handleRecover = () => {
    this.setState({ hasError: false, message: "" });
    this.props.onReset?.();
  };

  render() {
    if (this.state.hasError) {
      return (
        <main className="tl-main" id="main-content" tabIndex={-1}>
          <section className="tl-panel tl-stack" role="alert">
            <div className="tl-mono-label">UI Recovery</div>
            <h1 className="tl-h1">Something went wrong displaying this screen</h1>
            <p className="tl-muted">{this.state.message}</p>
            <div className="tl-row">
              <button type="button" className="tl-btn tl-btn-primary" onClick={this.handleRecover}>
                Recover and open Guide
              </button>
              <a href="/" className="tl-btn">
                Reload console
              </a>
            </div>
          </section>
        </main>
      );
    }
    return this.props.children;
  }
}
