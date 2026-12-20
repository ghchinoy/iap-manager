/**
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import React from 'react';

interface ErrorBoundaryProps {
  children: React.ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
  error: Error | null;
}

export default class ErrorBoundary extends React.Component<
  ErrorBoundaryProps,
  ErrorBoundaryState
> {
  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = { hasError: false, error: null };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { hasError: true, error };
  }

  componentDidCatch(error: Error, errorInfo: React.ErrorInfo): void {
    console.error('Uncaught UI render error:', error, errorInfo);
  }

  private handleReload = (): void => {
    window.location.reload();
  };

  render(): React.ReactNode {
    if (this.state.hasError) {
      return (
        <div
          style={{
            minHeight: '100vh',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            padding: '24px',
            background: 'var(--bg-canvas)',
          }}
        >
          <div className="card" style={{ maxWidth: '520px', width: '100%', marginBottom: 0 }}>
            <div className="card-header">
              <div>
                <h2 className="card-title" style={{ color: 'var(--status-danger)' }}>
                  Something went wrong
                </h2>
                <p className="card-subtitle">
                  An unexpected rendering error interrupted the IAP Access Manager interface.
                </p>
              </div>
            </div>
            <div className="card-body">
              {this.state.error?.message && (
                <div
                  className="banner error"
                  style={{
                    fontFamily: 'var(--font-mono)',
                    fontSize: '12.5px',
                    wordBreak: 'break-word',
                  }}
                >
                  <span>{this.state.error.message}</span>
                </div>
              )}
              <button
                type="button"
                className="btn btn-primary"
                onClick={this.handleReload}
              >
                Reload
              </button>
            </div>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
