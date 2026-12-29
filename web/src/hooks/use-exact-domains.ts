import { useQuery } from "@tanstack/react-query";

import { api } from "@/lib/api";
import { exactDomainsSupported } from "@/lib/egress";
import { queryKeys } from "@/lib/query/keys";

// Whether an exact domain allow rule is really exact on this server.
export function useExactDomains(): boolean {
  const { data } = useQuery({ queryKey: queryKeys.settings(), queryFn: api.settings });
  return exactDomainsSupported(data?.egress_state);
}
