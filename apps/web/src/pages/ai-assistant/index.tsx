import { PageHeader } from '../../components/ui/page-header';
import { PhasePlaceholder } from '../../components/ui/phase-placeholder';

export function AiAssistantPage() {
  return (
    <div>
      <PageHeader title="AI Assistant" description="Explain findings in plain language." />
      <PhasePlaceholder phase="Phase 10" title="AI explanations (optional provider)" />
    </div>
  );
}
