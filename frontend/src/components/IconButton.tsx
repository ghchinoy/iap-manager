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

export interface IconButtonProps<T extends string = string>
  extends Omit<React.ButtonHTMLAttributes<HTMLButtonElement>, 'aria-label' | 'children'> {
  /** Required non-empty accessible name exposed via aria-label (WCAG 2.2 Technique ARIA14). */
  ariaLabel: T extends '' ? never : T;
  /** Decorative icon rendered inside the button with aria-hidden="true". */
  icon: React.ReactNode;
}

/**
 * Shared accessible icon-only button primitive that requires a non-empty ariaLabel
 * at compile time, defaults to type="button", and hides decorative icons from
 * assistive technology.
 */
export function IconButton<T extends string>({
  ariaLabel,
  icon,
  type = 'button',
  className,
  ...rest
}: IconButtonProps<T>) {
  const decorativeIcon = React.isValidElement<Record<string, unknown>>(icon)
    ? React.cloneElement(icon, { 'aria-hidden': true })
    : icon;

  return (
    <button
      {...rest}
      type={type}
      aria-label={ariaLabel}
      className={className ? `icon-button ${className}` : 'icon-button'}
    >
      {decorativeIcon}
    </button>
  );
}
