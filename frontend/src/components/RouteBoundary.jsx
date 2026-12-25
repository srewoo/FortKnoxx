import { Component, Suspense } from "react";
import { ErrorState, LoadingState } from "@/components/states/PageState";

class Boundary extends Component {
  state = { message: "" };

  static getDerivedStateFromError(error) {
    return { message: error?.message || "Unexpected error" };
  }

  render() {
    if (!this.state.message) return this.props.children;
    return (
      <ErrorState
        error={this.state.message}
        notClean="Nothing on this page can be read as a result."
        onRetry={() => window.location.reload()}
      />
    );
  }
}

/** One page crashing or loading slowly must not take the navigation with it. */
export default function RouteBoundary({ children }) {
  return (
    <Boundary>
      <Suspense fallback={<LoadingState />}>{children}</Suspense>
    </Boundary>
  );
}
