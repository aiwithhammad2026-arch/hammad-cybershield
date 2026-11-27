import { PageHeader } from '../../components/ui/page-header';
import { PhasePlaceholder } from '../../components/ui/phase-placeholder';

export function ScannerPage() {
  return (
    <div>
      <PageHeader title="Website Scanner" description="Start a passive scan for a verified domain." />
      <PhasePlaceholder phase="Phase 6" title="Scan form and live progress" />
    </div>
  );
}
