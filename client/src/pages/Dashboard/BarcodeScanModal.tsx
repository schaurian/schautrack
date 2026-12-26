import { useState, useRef, useCallback, useEffect, useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import Quagga from '@ericblade/quagga2';
import { AlertCircle, Camera, Keyboard, Loader2, Upload } from 'lucide-react';
import { lookupBarcode } from '@/api/barcode';
import { localizeServerError } from '@/api/serverErrors';
import { MACRO_LABELS } from '@/lib/macros';
import { parseDecimalInput } from '@/lib/decimal';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';
import { cn } from '@/lib/utils';
import type { ScanResult } from './EntryForm';

interface Props {
  onResult: (result: ScanResult) => void;
  /** Leaves the scan view for the Add food form (its "Back" control). */
  onBack: () => void;
  enabledMacros: string[];
  /**
   * Add food keeps the panel mounted once opened and shows or hides it with
   * its view; while hidden the camera is off and the panel starts over.
   */
  isOpen?: boolean;
}

// 44px below lg; the selected mode reads by its border and weight, not a tint.
const MODE_ITEM = 'h-11 flex-1 lg:h-9 data-[state=on]:border-foreground data-[state=on]:font-semibold';

type Phase = 'scanning' | 'loading' | 'result' | 'error';
type Mode = 'camera' | 'upload' | 'manual';

interface ProductData {
  name?: string;
  caloriesPer100g: number;
  macrosPer100g: Record<string, number>;
  servingSize?: string | null;
  servingQuantity?: number | null;
  sourceUrl?: string;
}

const OFF_HOME = 'https://world.openfoodfacts.org';

/** The product's Open Food Facts page when the server named one, else the site. */
function attributionHref(product: ProductData | null): string {
  const url = product?.sourceUrl;
  return url && url.startsWith(`${OFF_HOME}/product/`) ? url : OFF_HOME;
}

/** The Add food "Scan barcode" view: camera, photo upload or a typed code, then a portion. */
export function BarcodePanel({ onResult, onBack, enabledMacros, isOpen = true }: Props) {
  const { t } = useTranslation('dashboard');
  const [phase, setPhase] = useState<Phase>('scanning');
  const [mode, setMode] = useState<Mode>('camera');
  const [barcode, setBarcode] = useState('');
  const [manualCode, setManualCode] = useState('');
  const [product, setProduct] = useState<ProductData | null>(null);
  const [grams, setGrams] = useState('100');
  const [errorMsg, setErrorMsg] = useState('');
  const [cameraAvailable, setCameraAvailable] = useState(true);
  const [scannerReady, setScannerReady] = useState(false);
  const scannerRef = useRef<HTMLDivElement>(null);
  const quaggaRunning = useRef(false);
  const fileInputRef = useRef<HTMLInputElement>(null);
  // Quagga2 fires onDetected several times per second and is prone to
  // single-read errors (especially the EAN-13 check digit). Require two
  // consecutive identical reads before triggering a lookup.
  const lastCodeRef = useRef<{ code: string; count: number }>({ code: '', count: 0 });

  // Incremented on every stopScanner so an in-flight Quagga.init (camera
  // permission prompt open while the modal closes) knows it went stale and
  // must shut the camera down instead of starting the scanner.
  const scanSessionRef = useRef(0);

  const stopScanner = useCallback(() => {
    scanSessionRef.current++;
    // Always detach the detection handler — it is registered before init
    // finishes, so it can exist while quaggaRunning is still false.
    Quagga.offDetected();
    if (quaggaRunning.current) {
      Quagga.stop();
      quaggaRunning.current = false;
    }
  }, []);

  const doLookup = useCallback(async (code: string) => {
    setBarcode(code);
    setPhase('loading');
    setErrorMsg('');
    stopScanner();
    // stopScanner bumps the session, and so does leaving the panel: a lookup
    // that answers after that is stale and must not put its product on the
    // reset panel (it showed instead of the camera next time, sweep WEB-19).
    const session = scanSessionRef.current;

    try {
      const res = await lookupBarcode(code);
      if (session !== scanSessionRef.current) return;
      if (!res.ok) {
        // An unknown product is an answer the UI phrases itself; any other
        // refusal is server prose, shown in the UI language when it is known.
        setErrorMsg(res.code === 'NOT_FOUND' || !res.error ? t('barcodeScan.errorProductNotFound') : localizeServerError(res.error));
        setPhase('error');
        return;
      }
      if (res.caloriesPer100g == null) {
        setErrorMsg(res.note || t('barcodeScan.errorNoCalorieData'));
        setProduct(null);
        setPhase('error');
        return;
      }
      const p: ProductData = {
        name: res.name,
        caloriesPer100g: res.caloriesPer100g,
        macrosPer100g: res.macrosPer100g || {},
        servingSize: res.servingSize,
        servingQuantity: res.servingQuantity,
        sourceUrl: res.sourceUrl,
      };
      setProduct(p);
      setGrams(String(p.servingQuantity || 100));
      setPhase('result');
    } catch {
      if (session !== scanSessionRef.current) return;
      setErrorMsg(t('barcodeScan.errorLookupFailed'));
      setPhase('error');
    }
  }, [stopScanner, t]);

  const startScanner = useCallback(() => {
    if (!scannerRef.current || quaggaRunning.current) return;
    const session = scanSessionRef.current;

    Quagga.init(
      {
        inputStream: {
          type: 'LiveStream',
          target: scannerRef.current,
          constraints: {
            facingMode: 'environment',
            width: { ideal: 640 },
            height: { ideal: 480 },
          },
        },
        decoder: {
          readers: ['ean_reader', 'ean_8_reader', 'upc_reader', 'upc_e_reader'],
        },
        locate: true,
      },
      (err: Error | null) => {
        if (session !== scanSessionRef.current) {
          // Scanner was stopped (modal closed / mode switched) while init
          // was acquiring the camera — release it instead of starting.
          if (!err) Quagga.stop();
          return;
        }
        if (err) {
          setCameraAvailable(false);
          return;
        }
        Quagga.start();
        quaggaRunning.current = true;
        setScannerReady(true);
      }
    );

    Quagga.onDetected((data) => {
      const code = data.codeResult?.code;
      if (!code || !/^\d{8,13}$/.test(code)) return;
      if (lastCodeRef.current.code === code) {
        lastCodeRef.current.count += 1;
        if (lastCodeRef.current.count >= 2) {
          doLookup(code);
        }
      } else {
        lastCodeRef.current = { code, count: 1 };
      }
    });
  }, [doLookup]);

  useEffect(() => {
    if (isOpen && phase === 'scanning' && mode === 'camera' && cameraAvailable) {
      const timer = setTimeout(startScanner, 100);
      return () => clearTimeout(timer);
    }
    return undefined;
  }, [isOpen, phase, mode, cameraAvailable, startScanner]);

  // Whatever happens to the dialog, the camera goes off with the panel.
  useEffect(() => stopScanner, [stopScanner]);

  useEffect(() => {
    if (!isOpen) {
      stopScanner();
      setPhase('scanning');
      setMode('camera');
      setBarcode('');
      setManualCode('');
      setProduct(null);
      setGrams('100');
      setErrorMsg('');
      setCameraAvailable(true);
      setScannerReady(false);
      lastCodeRef.current = { code: '', count: 0 };
    }
  }, [isOpen, stopScanner]);

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setErrorMsg('');

    const src = URL.createObjectURL(file);

    Quagga.decodeSingle(
      {
        src,
        numOfWorkers: 0,
        decoder: {
          readers: ['ean_reader', 'ean_8_reader', 'upc_reader', 'upc_e_reader'],
        },
        locate: true,
      },
      (result) => {
        URL.revokeObjectURL(src);
        const code = result?.codeResult?.code;
        if (code && /^\d{8,13}$/.test(code)) {
          doLookup(code);
        } else {
          setErrorMsg(t('barcodeScan.errorNoBarcodeInImage'));
        }
      }
    );

    // Reset file input so same file can be re-selected
    if (fileInputRef.current) fileInputRef.current.value = '';
  };

  const handleManualSubmit = (e: React.SubmitEvent) => {
    e.preventDefault();
    const code = manualCode.trim();
    if (/^\d{8,13}$/.test(code)) {
      doLookup(code);
    } else {
      setErrorMsg(t('barcodeScan.errorInvalidBarcode'));
    }
  };

  const handleModeSwitch = (newMode: Mode) => {
    if (newMode === mode) return;
    stopScanner();
    setMode(newMode);
    setErrorMsg('');
  };

  const scaled = useMemo(() => {
    if (!product) return null;
    const g = parseDecimalInput(grams) ?? 0;
    const factor = g / 100;
    const calories = Math.round(product.caloriesPer100g * factor);
    const macros: Record<string, number> = {};
    for (const [key, val] of Object.entries(product.macrosPer100g)) {
      macros[key] = Math.round(val * factor);
    }
    return { calories, macros };
  }, [product, grams]);

  const handleAddEntry = () => {
    if (!scaled || !product) return;
    onResult({
      calories: scaled.calories,
      name: product.name || '',
      macros: scaled.macros,
    });
  };

  const handleRetry = () => {
    setPhase('scanning');
    setBarcode('');
    setManualCode('');
    setProduct(null);
    setGrams('100');
    setErrorMsg('');
    lastCodeRef.current = { code: '', count: 0 };
  };

  const handleServingPreset = (g: number) => {
    setGrams(String(g));
  };

  const presetClass = (active: boolean) =>
    cn(active && 'border-foreground bg-accent font-semibold');

  return (
    <div className="flex flex-col gap-4">
      <h3 className="text-base font-semibold">{t('barcodeScan.modalTitle')}</h3>

      {phase === 'scanning' && (
        <ToggleGroup
          type="single"
          variant="outline"
          value={mode}
          onValueChange={(v) => { if (v) handleModeSwitch(v as Mode); }}
          className="w-full"
        >
          <ToggleGroupItem value="camera" className={MODE_ITEM}>
            <Camera aria-hidden="true" />{t('dashboard.cameraTab')}
          </ToggleGroupItem>
          <ToggleGroupItem value="upload" className={MODE_ITEM}>
            <Upload aria-hidden="true" />{t('dashboard.uploadTab')}
          </ToggleGroupItem>
          <ToggleGroupItem value="manual" className={MODE_ITEM}>
            <Keyboard aria-hidden="true" />{t('barcodeScan.manualTab')}
          </ToggleGroupItem>
        </ToggleGroup>
      )}

      {phase === 'scanning' && errorMsg && (
        <Alert variant="destructive">
          <AlertCircle aria-hidden="true" />
          <AlertDescription>{errorMsg}</AlertDescription>
        </Alert>
      )}

      {phase === 'scanning' && mode === 'camera' && (
        cameraAvailable ? (
          <div
            ref={scannerRef}
            className={cn(
              'relative aspect-[4/3] overflow-hidden rounded-lg bg-muted [&_canvas]:hidden',
              scannerReady ? '[&_video]:block [&_video]:h-full [&_video]:w-full [&_video]:object-cover' : '[&_video]:absolute [&_video]:opacity-0',
            )}
          >
            {!scannerReady && (
              <div className="absolute inset-0 z-10 flex flex-col items-center justify-center gap-3 text-muted-foreground">
                <Loader2 className="size-8 animate-spin" aria-hidden="true" />
                <span className="text-sm">{t('barcodeScan.startingCamera')}</span>
              </div>
            )}
            {scannerReady && <div className="pointer-events-none absolute inset-x-8 top-1/2 z-10 h-0.5 -translate-y-1/2 bg-background/80" />}
          </div>
        ) : (
          <Alert variant="destructive">
            <AlertCircle aria-hidden="true" />
            <AlertDescription>{t('barcodeScan.cameraNotAvailable')}</AlertDescription>
          </Alert>
        )
      )}

      {phase === 'scanning' && mode === 'upload' && (
        <div className="flex aspect-[4/3] flex-col items-center justify-center gap-3 rounded-lg bg-muted p-4 text-center">
          <p className="text-sm text-muted-foreground">{t('barcodeScan.uploadPhotoText')}</p>
          <Button type="button" variant="outline" onClick={() => fileInputRef.current?.click()}>
            <Upload aria-hidden="true" />{t('dashboard.uploadTab')}
          </Button>
          <input ref={fileInputRef} type="file" accept="image/*" className="sr-only" tabIndex={-1} onChange={handleFileChange} />
        </div>
      )}

      {phase === 'scanning' && mode === 'manual' && (
        <form onSubmit={handleManualSubmit} className="flex gap-2">
          <Input
            type="text"
            className="flex-1"
            value={manualCode}
            onChange={(e) => { setManualCode(e.target.value); setErrorMsg(''); }}
            placeholder={t('barcodeScan.enterBarcodePlaceholder')}
            aria-label={t('barcodeScan.enterBarcodePlaceholder')}
            inputMode="numeric"
            maxLength={13}
            autoFocus
          />
          <Button type="submit">{t('barcodeScan.lookUpButton')}</Button>
        </form>
      )}

      {phase === 'loading' && (
        <div className="flex flex-col items-center justify-center gap-3 py-12 text-muted-foreground" role="status">
          <Loader2 className="size-8 animate-spin" aria-hidden="true" />
          <span className="text-sm">{t('barcodeScan.lookingUpText', { barcode })}</span>
        </div>
      )}

      {phase === 'result' && product && scaled && (
        <div className="flex flex-col gap-4" data-testid="barcode-result">
          <div className="flex flex-col gap-1">
            {product.name && <p className="text-base font-semibold">{product.name}</p>}
            <p className="text-sm text-muted-foreground">
              {t('barcodeScan.calPer100g', { value: product.caloriesPer100g })}
              {product.servingSize && t('barcodeScan.servingSizeSuffix', { size: product.servingSize })}
            </p>
          </div>

          <div className="flex items-center gap-2">
            <div className="relative flex-1">
              <Input
                type="text"
                inputMode="numeric"
                className="pr-8 tabular-nums"
                aria-label={t('entries.qtyLabel')}
                value={grams}
                onChange={(e) => setGrams(e.target.value)}
              />
              <span className="pointer-events-none absolute right-3 top-1/2 -translate-y-1/2 text-sm text-muted-foreground">g</span>
            </div>
            {product.servingQuantity && product.servingQuantity !== 100 && (
              <Button
                type="button"
                variant="outline"
                aria-pressed={parseDecimalInput(grams) === product.servingQuantity}
                className={presetClass(parseDecimalInput(grams) === product.servingQuantity)}
                onClick={() => handleServingPreset(product.servingQuantity ?? 0)}
              >
                {product.servingSize || `${product.servingQuantity}g`}
              </Button>
            )}
            <Button
              type="button"
              variant="outline"
              aria-pressed={parseDecimalInput(grams) === 100}
              className={presetClass(parseDecimalInput(grams) === 100)}
              onClick={() => handleServingPreset(100)}
            >
              100g
            </Button>
          </div>

          <div className="flex flex-col items-center gap-2 rounded-lg border p-4">
            <p className="text-4xl font-semibold tabular-nums" data-testid="barcode-kcal">
              {t('barcodeScan.kcalValue', { value: scaled.calories })}
            </p>
            {Object.keys(scaled.macros).length > 0 && (
              <dl className="flex gap-6">
                {enabledMacros.map((key) => {
                  const val = scaled.macros[key];
                  if (val == null) return null;
                  const label = MACRO_LABELS[key as keyof typeof MACRO_LABELS];
                  return (
                    <div key={key} className="flex flex-col items-center">
                      <dd className="text-sm font-semibold tabular-nums">{val}g</dd>
                      <dt className="order-last text-xs text-muted-foreground">{label?.label || key}</dt>
                    </div>
                  );
                })}
              </dl>
            )}
          </div>

          <div className="flex flex-col gap-2 sm:flex-row-reverse">
            <Button type="button" className="sm:flex-1" onClick={handleAddEntry}>{t('barcodeScan.addEntryButton')}</Button>
            <Button type="button" variant="outline" className="sm:flex-1" onClick={handleRetry}>{t('barcodeScan.scanAnotherButton')}</Button>
          </div>
        </div>
      )}

      {phase === 'error' && (
        <div className="flex flex-col gap-3">
          <Alert variant="destructive">
            <AlertCircle aria-hidden="true" />
            <AlertDescription>{errorMsg}</AlertDescription>
          </Alert>
          <div className="flex flex-col gap-2 sm:flex-row-reverse">
            <Button type="button" className="sm:flex-1" onClick={handleRetry}>{t('barcodeScan.tryAgainButton')}</Button>
            <Button type="button" variant="outline" className="sm:flex-1" onClick={onBack}>{t('ui.back', { ns: 'common' })}</Button>
          </div>
        </div>
      )}

      {(phase === 'result' || phase === 'scanning') && (
        <p className="text-center text-xs text-muted-foreground">
          {t('barcodeScan.attributionPrefix')}{' '}
          <a href={phase === 'result' ? attributionHref(product) : OFF_HOME} data-testid="barcode-attribution" target="_blank" rel="noopener noreferrer" className="underline underline-offset-2 hover:text-foreground">
            {t('barcodeScan.attributionLinkText')}
          </a>
          {' '}&middot; ODbL
        </p>
      )}
    </div>
  );
}

export default BarcodePanel;
