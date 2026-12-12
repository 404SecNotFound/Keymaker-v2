import * as React from 'react';

import {cn} from '@/lib/utils';

const Textarea = React.forwardRef<HTMLTextAreaElement, React.ComponentProps<'textarea'>>(
  ({className, ...props}, ref) => {
    return (
      // autoComplete="off" by default: Chromium writes the value of every
      // other textarea into the profile's session-restore files, in clear,
      // and keeps it there across a browser restart. Every textarea in this
      // app can hold a secret or a decrypted result. A caller can still
      // override it.
      <textarea
        autoComplete="off"
        className={cn(
          'flex min-h-[80px] w-full rounded-md border border-input bg-background px-3 py-2 text-base ring-offset-background placeholder:text-muted-foreground focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:border-border disabled:bg-transparent disabled:text-subtle-foreground disabled:placeholder:text-subtle-foreground md:text-sm',
          className
        )}
        ref={ref}
        {...props}
      />
    );
  }
);
Textarea.displayName = 'Textarea';

export {Textarea};
