import { Component, type ErrorInfo, type ReactNode } from "react";

interface ErrorBoundaryProps {
  children: ReactNode;
}

interface ErrorBoundaryState {
  error: Error | null;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  override state: ErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { error };
  }

  override componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error("application_error_boundary", error.message, info.componentStack);
  }

  private readonly handleReload = (): void => {
    globalThis.location.reload();
  };

  override render(): ReactNode {
    if (this.state.error) {
      return (
        <div className="crash" role="alert">
          <p className="eyebrow">Something broke</p>
          <h1>The authentication console stopped rendering</h1>
          <p className="muted">
            {this.state.error.message || "An unknown rendering error occurred."}
          </p>
          <button type="button" className="button" onClick={this.handleReload}>
            Reload the console
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}
