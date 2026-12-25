import { AlertTriangle, CheckCircle2, Clock, FlaskConical, XCircle } from 'lucide-react';
import type { SupportStatus } from '../core/types';

interface StatusTextProps {
  status: SupportStatus;
  compact?: boolean;
}

export function StatusText({ status, compact = false }: StatusTextProps) {
  switch (status) {
    case 'Production Ready':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#15803D] whitespace-nowrap">
          <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          {compact ? 'Prod' : 'Production Ready'}
        </span>
      );
    case 'Supported':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#15803D] whitespace-nowrap">
          <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          Supported
        </span>
      );
    case 'Experimental':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#B45309] whitespace-nowrap">
          <FlaskConical className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          {compact ? 'Exp.' : 'Experimental'}
        </span>
      );
    case 'Planned':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#475569] whitespace-nowrap">
          <Clock className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          Planned
        </span>
      );
    case 'Unsupported':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#B91C1C] whitespace-nowrap">
          <XCircle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          {compact ? 'N/A' : 'Unsupported'}
        </span>
      );
    default:
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#64748B] whitespace-nowrap">
          <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          {status}
        </span>
      );
  }
}
