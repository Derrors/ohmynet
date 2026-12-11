import { useMemo } from "react";
import { encode } from "uqr";

export interface QrCodeSvgProps {
  value: string;
  size?: number;
  className?: string;
  title?: string;
}

/**
 * 纯前端渲染的 SVG 二维码组件（基于 uqr，MIT 许可证，零外部请求）。
 * 直接把二维码矩阵拼接为单个 SVG <path>，不使用 dangerouslySetInnerHTML。
 */
export function QrCodeSvg({
  value,
  size = 192,
  className,
  title,
}: QrCodeSvgProps) {
  const qr = useMemo(() => {
    if (!value) return null;
    const encoded = encode(value, { ecc: "M", border: 2 });
    const paths: string[] = [];
    for (let y = 0; y < encoded.size; y++) {
      const row = encoded.data[y];
      for (let x = 0; x < encoded.size; x++) {
        if (row[x]) {
          paths.push(`M${x},${y}h1v1h-1z`);
        }
      }
    }
    return {
      modules: encoded.size,
      d: paths.join(""),
    };
  }, [value]);

  if (!qr) {
    return null;
  }

  return (
    <svg
      role="img"
      aria-label={title || "QR Code"}
      width={size}
      height={size}
      viewBox={`0 0 ${qr.modules} ${qr.modules}`}
      shapeRendering="crispEdges"
      className={className}
    >
      {title && <title>{title}</title>}
      <rect width={qr.modules} height={qr.modules} fill="#ffffff" />
      <path d={qr.d} fill="#000000" />
    </svg>
  );
}
