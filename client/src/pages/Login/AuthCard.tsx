import type * as React from 'react';
import type { Control, FieldPath, FieldValues, RegisterOptions } from 'react-hook-form';
import { AlertCircle, CheckCircle2, Info } from 'lucide-react';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Card, CardContent, CardDescription, CardFooter, CardHeader } from '@/components/ui/card';
import { FormControl, FormField, FormItem, FormLabel, FormMessage } from '@/components/ui/form';
import { Input } from '@/components/ui/input';
import { Separator } from '@/components/ui/separator';
import { cn } from '@/lib/utils';

/**
 * Shared frame for the guest auth pages (Login, Register, Forgot, Reset,
 * VerifyEmail): a centred max-w-sm Card with a real <h1>, an optional
 * description, the body, and a footer row for the secondary links.
 */
export function AuthCard({ title, description, children, footer }: {
  title: string;
  description?: string;
  children: React.ReactNode;
  footer?: React.ReactNode;
}) {
  return (
    <div className="flex justify-center py-6 sm:py-12">
      <Card className="w-full max-w-sm gap-6 shadow-none">
        <CardHeader className="gap-1.5">
          <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
          {description && <CardDescription>{description}</CardDescription>}
        </CardHeader>
        <CardContent className="flex flex-col gap-4">{children}</CardContent>
        {footer && (
          <CardFooter className="flex-wrap justify-between gap-x-4 border-t text-sm">
            {footer}
          </CardFooter>
        )}
      </Card>
    </div>
  );
}

/** Text link for the auth card footers: 44px tall below lg, inline at lg. */
export const authLinkClass =
  'inline-flex min-h-11 items-center font-medium underline-offset-4 hover:underline lg:min-h-0';

/** Server or flow error, above the fields. shadcn Alert carries role="alert". */
export function ErrorAlert({ message, action }: { message: string; action?: React.ReactNode }) {
  return (
    <Alert variant="destructive">
      <AlertCircle aria-hidden="true" />
      <AlertDescription className="text-destructive">
        <p>{message}</p>
        {action}
      </AlertDescription>
    </Alert>
  );
}

/**
 * A confirmation or notice. role="status" (polite) rather than the Alert
 * default, so a success and an error never both answer getByRole('alert').
 */
export function NoticeAlert({ message, tone = 'success' }: { message: string; tone?: 'success' | 'info' }) {
  const Icon = tone === 'success' ? CheckCircle2 : Info;
  return (
    <Alert role="status">
      <Icon aria-hidden="true" />
      <AlertDescription className="text-foreground">
        <p>{message}</p>
      </AlertDescription>
    </Alert>
  );
}

/** "or" between the primary submit and the alternative sign-in buttons. */
export function OrSeparator({ label }: { label: string }) {
  return (
    <div className="flex items-center gap-3 text-xs text-muted-foreground">
      <Separator className="w-auto flex-1" />
      <span>{label}</span>
      <Separator className="w-auto flex-1" />
    </div>
  );
}

type TextFieldProps<T extends FieldValues> = {
  control: Control<T>;
  name: FieldPath<T>;
  label: string;
  /** Kept stable: other specs locate fields by these ids (#password, #confirm-password). */
  id: string;
  rules?: Omit<RegisterOptions<T, FieldPath<T>>, 'valueAsNumber' | 'valueAsDate' | 'setValueAs' | 'disabled'>;
  /** Rendered inside the input row, on the right (e.g. a match indicator). */
  adornment?: React.ReactNode;
  inputClassName?: string;
} & Omit<React.ComponentProps<'input'>, 'name' | 'id' | 'value' | 'defaultValue' | 'onChange' | 'onBlur' | 'ref'>;

/** One shadcn Form field: label, Input, and a FormMessage for its error. */
export function TextField<T extends FieldValues>({
  control, name, label, id, rules, adornment, inputClassName, ...input
}: TextFieldProps<T>) {
  return (
    <FormField
      control={control}
      name={name}
      rules={rules}
      render={({ field }) => (
        <FormItem>
          <FormLabel htmlFor={id}>{label}</FormLabel>
          <div className="relative">
            <FormControl id={id}>
              <Input {...input} {...field} className={cn(adornment ? 'pr-10' : undefined, inputClassName)} />
            </FormControl>
            {adornment && (
              <div className="pointer-events-none absolute inset-y-0 right-3 flex items-center">{adornment}</div>
            )}
          </div>
          <FormMessage />
        </FormItem>
      )}
    />
  );
}

/**
 * The server's captcha SVG is an opaque navy tile with pastel glyphs. Rendered
 * grayscale, and inverted in light mode, it reads as dark-on-light or
 * light-on-dark like the page around it instead of a navy tile on white.
 */
export function CaptchaImage({ svg, alt }: { svg: string; alt: string }) {
  return (
    <div className="flex justify-center">
      <img
        src={`data:image/svg+xml;base64,${btoa(svg)}`}
        alt={alt}
        width={150}
        height={50}
        className="h-[50px] w-[150px] rounded-md border grayscale invert dark:invert-0"
      />
    </div>
  );
}
