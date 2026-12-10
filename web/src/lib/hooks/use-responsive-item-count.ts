/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/lib/hooks/use-responsive-item-count.ts
 */

import { useEffect, useState } from "react";

export function useResponsiveItemCount(defaultCount = 5): number {
  const [count, setCount] = useState(defaultCount);

  useEffect(() => {
    const update = () => {
      if (window.innerWidth >= 1536) {
        setCount(7);
      } else if (window.innerWidth >= 1280) {
        setCount(6);
      } else {
        setCount(defaultCount);
      }
    };
    update();
    window.addEventListener("resize", update);
    return () => window.removeEventListener("resize", update);
  }, [defaultCount]);

  return count;
}
