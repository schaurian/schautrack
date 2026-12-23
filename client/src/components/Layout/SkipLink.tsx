import { useTranslation } from 'react-i18next';

const MAIN_ID = 'main-content';

/**
 * The first stop of the Tab order: "Skip to main content", visible only while
 * focused. It moves focus to <main> itself rather than following the
 * #fragment, so the URL keeps no hash and the next Tab lands on the page's
 * first control, past the sidebar or header. <main> is made focusable only
 * for that moment: a permanent tabIndex -1 would make every click on the page
 * focus <main> instead of leaving focus on <body>.
 */
export default function SkipLink() {
  const { t } = useTranslation('common');
  return (
    <a
      href={`#${MAIN_ID}`}
      onClick={(e) => {
        e.preventDefault();
        const main = document.getElementById(MAIN_ID);
        if (!main) return;
        main.setAttribute('tabindex', '-1');
        main.addEventListener('blur', () => main.removeAttribute('tabindex'), { once: true });
        main.focus();
      }}
      className="sr-only focus-visible:not-sr-only focus-visible:fixed focus-visible:top-[calc(0.5rem+env(safe-area-inset-top))] focus-visible:left-2 focus-visible:z-50 focus-visible:rounded-md focus-visible:border focus-visible:bg-background focus-visible:px-4 focus-visible:py-3 focus-visible:text-sm focus-visible:font-medium focus-visible:text-foreground focus-visible:shadow-md focus-visible:outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50"
    >
      {t('nav.skipToContent')}
    </a>
  );
}
