import { useParams } from 'react-router';
import { PageHeader } from '../../components/ui/page-header';
import { PhasePlaceholder } from '../../components/ui/phase-placeholder';

export function ScanDetailPage() {
  const { id } = useParams();
  return (
    <div>
      <PageHeader title="Scan detail" description={`Scan ${id ?? ''}`} />
      <PhasePlaceholder phase="Phase 6" title="Scan checks, findings, and evidence" />
    </div>
  );
}
