import { PageHeader } from '../../components/ui/page-header';
import { PhasePlaceholder } from '../../components/ui/phase-placeholder';

export function ReportsPage() {
  return (
    <div>
      <PageHeader title="Reports" description="Exported scan reports." />
      <PhasePlaceholder phase="Phase 8" title="Report generation and PDF download" />
    </div>
  );
}
