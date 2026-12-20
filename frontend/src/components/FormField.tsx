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

import React, { useId } from 'react';

export interface FormFieldProps {
  /** Optional explicit control ID; falls back to React.useId() when omitted. */
  id?: string;
  /** Persistent visible label text paired with the form control via htmlFor/id. */
  label: string;
  /** Optional additional class name(s) for the field container. */
  className?: string;
  /** Optional additional class name(s) for the <label> element. */
  labelClassName?: string;
  /** Optional inline styles for the field container. */
  style?: React.CSSProperties;
  /** Render function receiving the resolved control ID to attach to the input/select. */
  children: (controlId: string) => React.ReactNode;
}

/**
 * Shared accessible form field primitive that pairs a persistent visible <label>
 * with its form control via htmlFor/id (WCAG 2.2 Techniques H44 & G131).
 */
export function FormField({
  id,
  label,
  className,
  labelClassName,
  style,
  children,
}: FormFieldProps) {
  const generatedId = useId();
  const controlId = id ?? generatedId;

  return (
    <div className={className ? `form-field ${className}` : 'form-field'} style={style}>
      <label
        htmlFor={controlId}
        className={labelClassName ? `form-field-label ${labelClassName}` : 'form-field-label'}
      >
        {label}
      </label>
      {children(controlId)}
    </div>
  );
}
