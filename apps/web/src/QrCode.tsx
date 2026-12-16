import qrcode from 'qrcode-generator'

/** Draws the code as plain shapes in the page. The setup key never leaves the browser and is never put into an image
 *  address, where it could end up in a log. */
export function QrCode({ text }: { text: string }) {
  const qr = qrcode(0, 'M')
  qr.addData(text)
  qr.make()
  const n = qr.getModuleCount()
  let d = ''
  for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) if (qr.isDark(y, x)) d += `M${x + 4} ${y + 4}h1v1h-1z`
  return (
    <svg className="qr" role="img" aria-label="QR code for your authenticator app" viewBox={`0 0 ${n + 8} ${n + 8}`}
      shapeRendering="crispEdges">
      <rect width="100%" height="100%" fill="#fff" /><path d={d} fill="#141C2B" />
    </svg>
  )
}
