import { useQuery } from '@tanstack/react-query';
import { apiRequest } from '../../api/client';

type Project = { id: string; name: string };
type ProjectList = { items: Project[]; page: number; page_size: number; total: number };

export function useProjectMap() {
  return useQuery({
    queryKey: ['projects', 'all-for-map'],
    queryFn: async () => {
      const map = new Map<string, string>();
      let page = 1;
      const pageSize = 100;
      for (;;) {
        const res = await apiRequest<ProjectList>(`/api/v1/projects?page=${page}&page_size=${pageSize}`);
        for (const p of res.items ?? []) map.set(p.id, p.name);
        const total = res.total ?? 0;
        if (res.items.length === 0 || page * pageSize >= total) break;
        page += 1;
      }
      return map;
    },
    staleTime: 60_000,
  });
}

export function projectName(map: Map<string, string> | undefined, projectId: string): string {
  const name = map?.get(projectId);
  return name && name.trim() ? name : 'Unknown project';
}
