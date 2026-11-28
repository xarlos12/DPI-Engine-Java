import { useState, useCallback, useRef } from 'react';

/** Drag-and-drop + click upload card */
export default function UploadCard({ onFile, file }) {
  const [dragging, setDragging] = useState(false);
  const inputRef = useRef(null);

  const handleFiles = useCallback((files) => {
    if (!files || files.length === 0) return;
    const f = files[0];
    if (!f.name.toLowerCase().endsWith('.pcap') && !f.name.toLowerCase().endsWith('.cap')) {
      alert('Only .pcap files are accepted');
      return;
    }
    if (f.size > 10 * 1024 * 1024) {
      alert('File too large (max 10 MB)');
      return;
    }
    onFile(f);
  }, [onFile]);

  return (
    <div
      className={`drop-zone${dragging ? ' active' : ''}`}
      tabIndex={0}
      role="button"
      aria-label="Upload PCAP file"
      onClick={() => inputRef.current.click()}
      onKeyDown={e => e.key === 'Enter' && inputRef.current.click()}
      onDragOver={e => { e.preventDefault(); setDragging(true); }}
      onDragLeave={() => setDragging(false)}
      onDrop={e => { e.preventDefault(); setDragging(false); handleFiles(e.dataTransfer.files); }}
    >
      <input
        type="file" ref={inputRef} style={{ display: 'none' }}
        accept=".pcap,.cap"
        onChange={e => handleFiles(e.target.files)}
      />
      <div className="icon">📡</div>
      {file
        ? <><p style={{ fontWeight: 700 }}>{file.name}</p><p>{(file.size / 1024).toFixed(1)} KB selected</p></>
        : <><p style={{ fontWeight: 600 }}>Drag &amp; drop a .pcap file here</p><p>or click to browse (max 10 MB)</p></>
      }
    </div>
  );
}
