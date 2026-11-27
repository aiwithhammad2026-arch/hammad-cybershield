import { useParams } from 'react-router';
import { PageHeader } from '../../components/ui/page-header';
import { PhasePlaceholder } from '../../components/ui/phase-placeholder';

export function ProjectDetailPage() {
  const { id } = useParams();
  return (
    <div>
      <PageHeader title="Project detail" description={`Project ${id ?? ''}`} />
      <PhasePlaceholder phase="Phase 5" title="Verification, settings, and scan history" />
    </div>
  );
}
