import { useQuery } from "@tanstack/react-query";
import { ErrorBox, Panel } from "@/components/bits";

type Schema = { $ref?: string; type?: string | string[]; enum?: string[]; required?: string[]; properties?: Record<string, Schema>; items?: Schema };
type Operation = { summary?: string; description?: string; requestBody?: { content: Record<string, { schema: Schema }> }; responses: Record<string, { description?: string }> };
type Spec = { servers: { url: string }[]; paths: Record<string, Record<string, Operation>>; components: { schemas: Record<string, Schema> } };

const url = `${import.meta.env.BASE_URL}openapi.json`;

export default function Docs() {
  const { data: spec, isError } = useQuery<Spec>({
    queryKey: ["openapi"],
    queryFn: async () => {
      const res = await fetch(url);
      if (!res.ok) throw new Error("Unavailable");
      return res.json();
    },
  });
  const resolve = (s?: Schema) => (s?.$ref ? spec!.components.schemas[s.$ref.split("/").pop()!] : s);

  return (
    <div className="space-y-3 text-[13px] max-w-4xl">
      <h1 className="text-2xl font-bold">API documentation</h1>
      <p>Read-only JSON routes used by Qubnet. Full response shapes are in <a className="text-primary underline" href={url}>openapi.json</a>.</p>
      <p className="text-muted-foreground">No API key. No uptime or compatibility promise yet. Browsers on other sites are blocked (no CORS), so call it from a server or script. The <a className="underline" href="/about">privacy notes</a> apply.</p>
      {isError && <ErrorBox message="The API description could not be loaded." />}
      {spec && Object.entries(spec.paths).flatMap(([path, methods]) =>
        Object.entries(methods).map(([method, op]) => {
          const body = resolve(op.requestBody?.content["application/json"]?.schema);
          const full = `${spec.servers[0].url}${path}`;
          return (
            <Panel key={method + path} testId={`api-${path}`}>
              <h2 className="font-mono font-semibold break-all">{method.toUpperCase()} {full}</h2>
              <p>{op.summary}</p>
              {op.description && <p className="text-muted-foreground text-xs mt-1">{op.description}</p>}
              {body?.properties && (
                <ul className="mt-2 text-xs">
                  {Object.entries(body.properties).map(([name, raw]) => {
                    const field = resolve(raw)!;
                    return (
                      <li key={name}>
                        <code>{name}</code> — {field.enum?.join(" | ") ?? [field.type].flat().join(" | ")}
                        {body.required?.includes(name) ? ", required" : ""}
                      </li>
                    );
                  })}
                </ul>
              )}
              <p className="mt-2 text-xs text-muted-foreground">
                {Object.entries(op.responses).map(([code, r]) => `${code} ${r.description ?? ""}`).join(" · ")}
              </p>
            </Panel>
          );
        }),
      )}
      <Panel title="Example">
        <pre className="font-mono text-[11px] whitespace-pre-wrap break-all">{`curl -X POST ${window.location.origin}/api/scan/authorities \\
  -H 'content-type: application/json' \\
  -d '{"network":"mainnet-beta","addresses":["EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"]}'`}</pre>
      </Panel>
    </div>
  );
}
