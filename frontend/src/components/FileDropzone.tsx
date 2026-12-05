import { useRef, useState, type ChangeEvent, type DragEvent } from 'react';
import { FileUp, ShieldCheck } from 'lucide-react';
import { formatBytes } from '../utils/format';

interface FileDropzoneProps {
  maxFileSizeBytes: number;
  allowedExtensions: string[];
  disabled?: boolean;
  onFileSelected: (file: File) => void;
}

export function FileDropzone({
  maxFileSizeBytes,
  allowedExtensions,
  disabled,
  onFileSelected,
}: FileDropzoneProps) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);

  const acceptList = allowedExtensions.map((ext) => `.${ext}`).join(',');

  const handleFiles = (files: FileList | null) => {
    if (!files || files.length === 0 || disabled) return;
    onFileSelected(files[0]);
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragging(false);
    handleFiles(e.dataTransfer.files);
  };

  const handleChange = (e: ChangeEvent<HTMLInputElement>) => {
    handleFiles(e.target.files);
    e.target.value = '';
  };

  return (
    <div
      role="button"
      tabIndex={disabled ? -1 : 0}
      aria-label="Upload file dropzone"
      onClick={() => !disabled && inputRef.current?.click()}
      onKeyDown={(e) => {
        if (!disabled && (e.key === 'Enter' || e.key === ' ')) {
          e.preventDefault();
          inputRef.current?.click();
        }
      }}
      onDragOver={(e) => {
        e.preventDefault();
        if (!disabled) setDragging(true);
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={handleDrop}
      className={`group flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed p-10 text-center transition ${
        disabled
          ? 'cursor-not-allowed border-slate-800 bg-slate-900/40 opacity-60'
          : dragging
            ? 'border-sky-400 bg-sky-500/10'
            : 'border-slate-700 bg-slate-900/70 hover:border-sky-500/70 hover:bg-slate-900'
      }`}
    >
      <input
        ref={inputRef}
        type="file"
        accept={acceptList}
        disabled={disabled}
        onChange={handleChange}
        className="sr-only"
      />
      <div className="mb-4 rounded-full bg-sky-500/10 p-4 text-sky-400 ring-1 ring-sky-500/30">
        <FileUp className="h-7 w-7" aria-hidden="true" />
      </div>
      <p className="text-base font-semibold text-slate-100">
        Drag &amp; drop a file here, or <span className="text-sky-400 underline">browse</span>
      </p>
      <p className="mt-2 text-xs text-slate-400">
        Maximum file size: <span className="font-mono text-slate-200">{formatBytes(maxFileSizeBytes)}</span>
      </p>
      <div className="mt-3 flex max-w-xl flex-wrap justify-center gap-1.5">
        {allowedExtensions.map((ext) => (
          <span
            key={ext}
            className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-slate-300"
          >
            .{ext}
          </span>
        ))}
      </div>
      <p className="mt-4 flex items-center gap-1.5 text-xs text-slate-500">
        <ShieldCheck className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
        Files are isolated in private quarantine with opaque UUID keys and never executed or previewed.
      </p>
    </div>
  );
}
