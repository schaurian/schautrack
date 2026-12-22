import { useState, useRef, useCallback, useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import { AlertCircle, Camera, Loader2, ShieldCheck, Upload } from 'lucide-react';
import { estimateCalories } from '@/api/ai';
import { ApiError } from '@/api/client';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';
import type { ScanResult } from './EntryForm';

interface Props {
  onResult: (result: ScanResult) => void;
  /** Leaves the photo view for the Add food form (its "Back" control). */
  onBack: () => void;
  enabledMacros: string[];
  providerName: string | null;
  /** The user already agreed to send photos to providerName. */
  consented?: boolean;
  /** Records the user's consent; the panel shows the camera once it resolves. */
  onConsent?: () => Promise<void>;
  /**
   * Add food keeps the panel mounted once opened and shows or hides it with
   * its view; while hidden the camera is off and the panel starts over.
   */
  isOpen?: boolean;
}

type Mode = 'camera' | 'upload';
type Phase = 'capture' | 'loading' | 'error';

// 44px below lg; the selected mode reads by its border and weight, not a tint.
const MODE_ITEM = 'h-11 flex-1 lg:h-9 data-[state=on]:border-foreground data-[state=on]:font-semibold';

function resizeImage(file: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const img = new Image();
    const url = URL.createObjectURL(file);
    img.onload = () => {
      URL.revokeObjectURL(url);
      const maxSize = 1024;
      let { width, height } = img;
      if (width > maxSize || height > maxSize) {
        if (width > height) {
          height = Math.round(height * maxSize / width);
          width = maxSize;
        } else {
          width = Math.round(width * maxSize / height);
          height = maxSize;
        }
      }
      const canvas = document.createElement('canvas');
      canvas.width = width;
      canvas.height = height;
      const ctx = canvas.getContext('2d');
      if (!ctx) { reject(new Error('No canvas context')); return; }
      ctx.drawImage(img, 0, 0, width, height);
      resolve(canvas.toDataURL('image/jpeg', 0.85));
    };
    img.onerror = () => { URL.revokeObjectURL(url); reject(new Error('Failed to load image')); };
    img.src = url;
  });
}

function captureFrame(video: HTMLVideoElement): string {
  const canvas = document.createElement('canvas');
  const maxSize = 1024;
  let { videoWidth: width, videoHeight: height } = video;
  if (width > maxSize || height > maxSize) {
    if (width > height) {
      height = Math.round(height * maxSize / width);
      width = maxSize;
    } else {
      width = Math.round(width * maxSize / height);
      height = maxSize;
    }
  }
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d');
  if (!ctx) return '';
  ctx.drawImage(video, 0, 0, width, height);
  return canvas.toDataURL('image/jpeg', 0.85);
}

/** The Add food "Photo" view: take or upload a photo and let the AI estimate it. */
export function AIPhotoPanel({ onResult, onBack, providerName, consented = false, onConsent, isOpen = true }: Props) {
  const { t } = useTranslation('dashboard');
  // First use: nothing is captured or sent before the user agrees, once, to
  // send photos to the named provider (App Store 5.1.2, GDPR Art. 7).
  const needsConsent = providerName != null && !consented;
  const [consenting, setConsenting] = useState(false);
  const [consentError, setConsentError] = useState(false);
  const [mode, setMode] = useState<Mode>('camera');
  const [phase, setPhase] = useState<Phase>('capture');
  const [imageData, setImageData] = useState<string | null>(null);
  const [context, setContext] = useState('');
  const [errorMsg, setErrorMsg] = useState('');
  const videoRef = useRef<HTMLVideoElement>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [cameraReady, setCameraReady] = useState(false);

  // Incremented on every stopCamera so an in-flight getUserMedia (e.g. the
  // permission prompt is open while the modal closes) knows it went stale
  // and must release the acquired tracks instead of orphaning a live stream.
  const cameraSessionRef = useRef(0);

  const stopCamera = useCallback(() => {
    cameraSessionRef.current++;
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((t) => t.stop());
      streamRef.current = null;
    }
  }, []);

  const startCamera = useCallback(async () => {
    stopCamera();
    const session = cameraSessionRef.current;
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: 'environment', width: { ideal: 1024 }, height: { ideal: 768 } },
      });
      if (session !== cameraSessionRef.current) {
        // Camera was stopped (modal closed / mode switched) while we were
        // waiting — turn the stream off again immediately.
        stream.getTracks().forEach((t) => t.stop());
        return;
      }
      streamRef.current = stream;
      if (videoRef.current) {
        videoRef.current.srcObject = stream;
      }
    } catch {
      if (session !== cameraSessionRef.current) return;
      setErrorMsg(t('aiPhoto.errorCameraAccess'));
      setMode('upload');
    }
  }, [stopCamera, t]);

  useEffect(() => {
    if (isOpen && !needsConsent && mode === 'camera' && phase === 'capture' && !imageData) {
      startCamera();
    }
    return () => {
      if (mode === 'camera') stopCamera();
    };
  }, [isOpen, needsConsent, mode, phase, imageData, startCamera, stopCamera]);

  // Whatever happens to the dialog, the camera goes off with the panel.
  useEffect(() => stopCamera, [stopCamera]);

  // Bumped whenever the panel is left, so an estimate that answers after Back
  // (the user typed the food by hand meanwhile) is dropped instead of
  // overwriting the form (sweep WEB-19).
  const estimateSessionRef = useRef(0);

  useEffect(() => {
    if (!isOpen) {
      estimateSessionRef.current++;
      stopCamera();
      setMode('camera');
      setPhase('capture');
      setImageData(null);
      setContext('');
      setErrorMsg('');
      setCameraReady(false);
    }
  }, [isOpen, stopCamera]);

  const handleCapture = () => {
    if (!videoRef.current) return;
    const data = captureFrame(videoRef.current);
    if (data) {
      setImageData(data);
      stopCamera();
    }
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const data = await resizeImage(file);
      setImageData(data);
    } catch {
      setErrorMsg(t('aiPhoto.errorProcessImage'));
    }
  };

  const handleConsent = async () => {
    if (!onConsent) return;
    setConsenting(true);
    setConsentError(false);
    try {
      await onConsent();
    } catch {
      setConsentError(true);
    } finally {
      setConsenting(false);
    }
  };

  const handleEstimate = async () => {
    if (!imageData || needsConsent) return;
    setPhase('loading');
    setErrorMsg('');
    const session = estimateSessionRef.current;
    try {
      const res = await estimateCalories({ image: imageData, context: context || undefined });
      if (session !== estimateSessionRef.current) return;
      if (res.ok && res.calories != null) {
        // Auto-fill the entry form and close
        onResult({
          calories: res.calories,
          name: res.food || '',
          macros: res.macros,
        });
        return;
      } else {
        setErrorMsg(res.error || t('aiPhoto.errorEstimationFailed'));
        setPhase('error');
      }
    } catch (err) {
      if (session !== estimateSessionRef.current) return;
      setErrorMsg(err instanceof ApiError ? err.message : t('aiPhoto.errorEstimationFailedRetry'));
      setPhase('error');
    }
  };

  const handleRetry = () => {
    setPhase('capture');
    setImageData(null);
    setErrorMsg('');
    if (mode === 'camera') startCamera();
  };

  const handleModeSwitch = (newMode: Mode) => {
    if (newMode === mode) return;
    stopCamera();
    setMode(newMode);
    setImageData(null);
    setPhase('capture');
    setErrorMsg('');
  };

  if (needsConsent) {
    return (
      <div className="flex flex-col gap-4" data-testid="ai-photo-consent">
        <h3 className="text-base font-semibold">{t('aiPhoto.consentTitle')}</h3>
        <div className="flex gap-3 rounded-lg border bg-muted/40 p-4">
          <ShieldCheck className="mt-0.5 size-5 shrink-0 text-muted-foreground" aria-hidden="true" />
          <div className="flex flex-col gap-2 text-sm">
            <p className="font-medium">{t('aiPhoto.sentToProviderNotice', { provider: providerName })}</p>
            <p className="text-muted-foreground">{t('aiPhoto.consentBody')}</p>
          </div>
        </div>
        {consentError && (
          <Alert variant="destructive">
            <AlertCircle aria-hidden="true" />
            <AlertDescription>{t('aiPhoto.consentFailed')}</AlertDescription>
          </Alert>
        )}
        <div className="flex flex-col gap-2 sm:flex-row-reverse">
          <Button type="button" className="sm:flex-1" onClick={handleConsent} disabled={consenting}>
            {consenting && <Loader2 className="animate-spin" aria-hidden="true" />}
            {t('aiPhoto.consentAccept')}
          </Button>
          <Button type="button" variant="outline" className="sm:flex-1" onClick={onBack}>{t('aiPhoto.consentDecline')}</Button>
        </div>
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      <h3 className="text-base font-semibold">{t('aiPhoto.modalTitle')}</h3>

      {phase === 'capture' && !imageData && (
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
        </ToggleGroup>
      )}

      {/* A capture-time problem (no camera, unreadable image) sits on top. */}
      {phase === 'capture' && errorMsg && (
        <Alert variant="destructive">
          <AlertCircle aria-hidden="true" />
          <AlertDescription>{errorMsg}</AlertDescription>
        </Alert>
      )}

      {phase === 'capture' && (
        <div className="relative flex aspect-[4/3] items-center justify-center overflow-hidden rounded-lg bg-muted [&_video]:block [&_video]:h-full [&_video]:w-full [&_video]:object-cover">
          {mode === 'camera' && !imageData && (
            <>
              {!cameraReady && (
                <div className="absolute inset-0 z-10 flex flex-col items-center justify-center gap-3 text-muted-foreground">
                  <Loader2 className="size-8 animate-spin" aria-hidden="true" />
                  <span className="text-sm">{t('aiPhoto.startingCamera')}</span>
                </div>
              )}
              <video ref={videoRef} autoPlay playsInline muted onPlaying={() => setCameraReady(true)} className={cameraReady ? '' : 'opacity-0'} />
              <button
                type="button"
                className="absolute bottom-3 left-1/2 size-14 -translate-x-1/2 cursor-pointer rounded-full border-4 border-background bg-foreground/30 outline-none transition-colors hover:bg-foreground/50 focus-visible:ring-[3px] focus-visible:ring-ring/50"
                onClick={handleCapture}
                aria-label={t('aiPhoto.capturePhotoAriaLabel')}
              />
            </>
          )}
          {mode === 'upload' && !imageData && (
            <div className="flex flex-col items-center gap-3 p-4 text-center">
              <p className="text-sm text-muted-foreground">{t('aiPhoto.selectImageText')}</p>
              <Button type="button" variant="outline" onClick={() => fileInputRef.current?.click()}>
                <Upload aria-hidden="true" />{t('dashboard.uploadTab')}
              </Button>
              <input ref={fileInputRef} type="file" accept="image/*" className="sr-only" tabIndex={-1} onChange={handleFileChange} />
            </div>
          )}
          {imageData && (
            <img src={imageData} alt={t('aiPhoto.foodPreviewAlt')} className="h-full w-full object-contain" />
          )}
        </div>
      )}

      {phase === 'capture' && imageData && (
        <div className="flex flex-col gap-3">
          <Input
            type="text"
            value={context}
            onChange={(e) => setContext(e.target.value)}
            placeholder={t('aiPhoto.contextPlaceholder')}
            aria-label={t('aiPhoto.contextPlaceholder')}
            maxLength={200}
          />
          <div className="flex flex-col gap-2 sm:flex-row-reverse">
            <Button type="button" className="sm:flex-1" onClick={handleEstimate}>{t('aiPhoto.estimateButton')}</Button>
            <Button type="button" variant="outline" className="sm:flex-1" onClick={handleRetry}>{t('aiPhoto.retakeButton')}</Button>
          </div>
        </div>
      )}

      {phase === 'loading' && (
        <div className="flex flex-col items-center justify-center gap-3 py-12 text-muted-foreground" role="status">
          <Loader2 className="size-8 animate-spin" aria-hidden="true" />
          <span className="text-sm">{t('aiPhoto.analyzingText')}</span>
        </div>
      )}

      {phase === 'error' && (
        <div className="flex flex-col gap-3">
          <Alert variant="destructive">
            <AlertCircle aria-hidden="true" />
            <AlertDescription>{errorMsg}</AlertDescription>
          </Alert>
          <div className="flex flex-col gap-2 sm:flex-row-reverse">
            <Button type="button" className="sm:flex-1" onClick={handleRetry}>{t('aiPhoto.retryButton')}</Button>
            <Button type="button" variant="outline" className="sm:flex-1" onClick={onBack}>{t('ui.back', { ns: 'common' })}</Button>
          </div>
        </div>
      )}

      {providerName && (
        <p className="text-center text-xs text-muted-foreground">
          {t('aiPhoto.sentToProviderNotice', { provider: providerName })}
        </p>
      )}
    </div>
  );
}

export default AIPhotoPanel;
