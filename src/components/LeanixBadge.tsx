import { Archive, ExternalLink } from 'lucide-react'
import type { Asset } from '../lib/types'
import { factSheetTypeLabel } from '../lib/labels'

/** Kennzeichnung für IT-Systeme, deren Stammdaten aus LeanIX kommen */
export function LeanixBadge({ asset, link = false }: { asset: Pick<Asset, 'source' | 'external_type' | 'external_url' | 'archived_at'>; link?: boolean }) {
  if (asset.source !== 'leanix') return null
  const label = `LeanIX${asset.external_type ? ` · ${factSheetTypeLabel[asset.external_type] ?? asset.external_type}` : ''}`
  const cls = 'inline-flex items-center gap-1 rounded border border-brand-100 bg-brand-50 px-1.5 py-0.5 text-[11px] font-medium text-brand-700'
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      {link && asset.external_url
        ? <a href={asset.external_url} target="_blank" rel="noreferrer" className={`${cls} hover:underline`} onClick={(e) => e.stopPropagation()}>{label}<ExternalLink className="size-3" /></a>
        : <span className={cls}>{label}</span>}
      {asset.archived_at && (
        <span className="inline-flex items-center gap-1 rounded border border-line bg-surface-2 px-1.5 py-0.5 text-[11px] font-medium text-ink-500">
          <Archive className="size-3" />in LeanIX archiviert
        </span>
      )}
    </span>
  )
}
