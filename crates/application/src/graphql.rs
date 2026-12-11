//! GraphQL (ADR 0033): reading an endpoint's schema through introspection
//! and sending one well-formed operation for each field, with its
//! arguments as variables. The operations land in history, where the
//! scanner tests every variable like any other JSON value.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use krypton_domain::{Actor, GraphqlSpec, JobLimits, JobResult, Source};
use krypton_proxy::client::ClientOptions;
use serde_json::{Value, json};
use url::{Position, Url};

use crate::jobs::{Inspector, JobPlan, JobWork, Planned, StartedJob};
use crate::service::{AppError, Krypton};
use crate::sitemap::split_message;

type Result<T> = std::result::Result<T, AppError>;

/// Introspection with argument and field types unwrapped four levels, so
/// `[ID!]!` reads in full.
pub(crate) const INTROSPECTION: &str = "query IntrospectionQuery { __schema { queryType { name } mutationType { name } types { kind name fields(includeDeprecated: true) { name args { name type { ...T } } type { ...T } } inputFields { name type { ...T } } enumValues(includeDeprecated: true) { name } } } } fragment T on __Type { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name } } } } }";

/// Most fields of a type put in a selection.
const MAX_SELECTED: usize = 12;
/// Most operations sent for one endpoint.
const MAX_OPERATIONS: usize = 500;

/// A type as an argument or field has it: wrappers and a named type.
#[derive(Debug, Clone, PartialEq)]
enum TypeRef {
    Named(String),
    NonNull(Box<TypeRef>),
    List(Box<TypeRef>),
}

impl TypeRef {
    fn parse(value: &Value) -> Option<TypeRef> {
        match value.get("kind")?.as_str()? {
            "NON_NULL" => Some(TypeRef::NonNull(Box::new(TypeRef::parse(
                value.get("ofType")?,
            )?))),
            "LIST" => Some(TypeRef::List(Box::new(TypeRef::parse(
                value.get("ofType")?,
            )?))),
            _ => Some(TypeRef::Named(value.get("name")?.as_str()?.to_string())),
        }
    }

    /// As written in a query, such as `[ID!]!`.
    fn written(&self) -> String {
        match self {
            TypeRef::Named(name) => name.clone(),
            TypeRef::NonNull(inner) => format!("{}!", inner.written()),
            TypeRef::List(inner) => format!("[{}]", inner.written()),
        }
    }

    fn name(&self) -> &str {
        match self {
            TypeRef::Named(name) => name,
            TypeRef::NonNull(inner) | TypeRef::List(inner) => inner.name(),
        }
    }

    fn required(&self) -> bool {
        matches!(self, TypeRef::NonNull(_))
    }
}

#[derive(Debug, Clone)]
struct Field {
    name: String,
    args: Vec<(String, TypeRef)>,
    ty: TypeRef,
}

#[derive(Debug, Clone)]
struct Type {
    kind: String,
    fields: Vec<Field>,
    inputs: Vec<(String, TypeRef)>,
    enums: Vec<String>,
}

/// A schema read from an introspection answer.
#[derive(Debug, Clone)]
pub(crate) struct Schema {
    query: Option<String>,
    mutation: Option<String>,
    types: HashMap<String, Type>,
}

impl Schema {
    pub(crate) fn parse(answer: &Value) -> Option<Schema> {
        let schema = answer.get("data")?.get("__schema")?;
        let root = |key: &str| {
            schema
                .get(key)
                .and_then(|t| t.get("name"))
                .and_then(Value::as_str)
                .map(str::to_string)
        };
        let pairs = |list: Option<&Value>| -> Vec<(String, TypeRef)> {
            list.and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|a| {
                    Some((
                        a.get("name")?.as_str()?.to_string(),
                        TypeRef::parse(a.get("type")?)?,
                    ))
                })
                .collect()
        };
        let mut types = HashMap::new();
        for t in schema.get("types")?.as_array()? {
            let Some(name) = t.get("name").and_then(Value::as_str) else {
                continue;
            };
            let fields = t
                .get("fields")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|f| {
                    Some(Field {
                        name: f.get("name")?.as_str()?.to_string(),
                        args: pairs(f.get("args")),
                        ty: TypeRef::parse(f.get("type")?)?,
                    })
                })
                .collect();
            let enums = t
                .get("enumValues")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|e| e.get("name")?.as_str().map(str::to_string))
                .collect();
            types.insert(
                name.to_string(),
                Type {
                    kind: t
                        .get("kind")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    fields,
                    inputs: pairs(t.get("inputFields")),
                    enums,
                },
            );
        }
        Some(Schema {
            query: root("queryType"),
            mutation: root("mutationType"),
            types,
        })
    }

    fn kind(&self, name: &str) -> &str {
        match name {
            "String" | "ID" | "Int" | "Float" | "Boolean" => "SCALAR",
            _ => self.types.get(name).map_or("SCALAR", |t| t.kind.as_str()),
        }
    }

    /// A value of a type to send: plain text for strings, small numbers,
    /// the first value of an enum, and input objects with their required
    /// fields filled in.
    fn sample(&self, ty: &TypeRef, depth: usize) -> Value {
        match ty {
            TypeRef::NonNull(inner) => self.sample(inner, depth),
            TypeRef::List(inner) => json!([self.sample(inner, depth)]),
            TypeRef::Named(name) => match name.as_str() {
                "Int" => json!(1),
                "Float" => json!(1.0),
                "Boolean" => json!(true),
                "ID" => json!("1"),
                "String" => json!("krypton"),
                _ => match self.types.get(name) {
                    Some(t) if t.kind == "ENUM" => {
                        t.enums.first().map_or(Value::Null, |e| json!(e))
                    }
                    Some(t) if t.kind == "INPUT_OBJECT" && depth < 3 => {
                        let mut object = serde_json::Map::new();
                        for (field, field_ty) in &t.inputs {
                            if field_ty.required() || depth == 0 {
                                object.insert(field.clone(), self.sample(field_ty, depth + 1));
                            }
                        }
                        Value::Object(object)
                    }
                    _ => json!("krypton"),
                },
            },
        }
    }

    /// The fields to ask for of a type: its scalars, or the type's name
    /// when it has none.
    fn selection(&self, ty: &TypeRef) -> String {
        match self.kind(ty.name()) {
            "SCALAR" | "ENUM" => String::new(),
            "OBJECT" => {
                let scalars: Vec<&str> = self
                    .types
                    .get(ty.name())
                    .map(|t| {
                        t.fields
                            .iter()
                            .filter(|f| {
                                f.args.iter().all(|(_, a)| !a.required())
                                    && matches!(self.kind(f.ty.name()), "SCALAR" | "ENUM")
                            })
                            .map(|f| f.name.as_str())
                            .take(MAX_SELECTED)
                            .collect()
                    })
                    .unwrap_or_default();
                if scalars.is_empty() {
                    " { __typename }".into()
                } else {
                    format!(" {{ {} }}", scalars.join(" "))
                }
            }
            _ => " { __typename }".into(),
        }
    }

    /// One operation per field of the query root, and of the mutation
    /// root when asked: `(name, query, variables)`.
    pub(crate) fn operations(&self, mutations: bool) -> Vec<(String, String, Value)> {
        let mut out = Vec::new();
        let mut roots = vec![("query", self.query.clone())];
        if mutations {
            roots.push(("mutation", self.mutation.clone()));
        }
        for (keyword, root) in roots {
            let Some(root) = root.and_then(|r| self.types.get(&r)) else {
                continue;
            };
            for field in &root.fields {
                let declared: Vec<String> = field
                    .args
                    .iter()
                    .map(|(name, ty)| format!("${name}: {}", ty.written()))
                    .collect();
                let passed: Vec<String> = field
                    .args
                    .iter()
                    .map(|(name, _)| format!("{name}: ${name}"))
                    .collect();
                let variables: serde_json::Map<String, Value> = field
                    .args
                    .iter()
                    .map(|(name, ty)| (name.clone(), self.sample(ty, 0)))
                    .collect();
                let operation = format!("krypton_{}", field.name);
                let query = format!(
                    "{keyword} {operation}{} {{ {}{}{} }}",
                    if declared.is_empty() {
                        String::new()
                    } else {
                        format!("({})", declared.join(", "))
                    },
                    field.name,
                    if passed.is_empty() {
                        String::new()
                    } else {
                        format!("({})", passed.join(", "))
                    },
                    self.selection(&field.ty)
                );
                out.push((operation, query, Value::Object(variables)));
                if out.len() >= MAX_OPERATIONS {
                    return out;
                }
            }
        }
        out
    }
}

/// The body of a GraphQL request.
fn body(operation: Option<&str>, query: &str, variables: &Value) -> String {
    let mut body = json!({ "query": query, "variables": variables });
    if let Some(name) = operation {
        body["operationName"] = json!(name);
    }
    body.to_string()
}

struct GraphqlWork {
    url: Url,
    role: Option<String>,
    mutations: bool,
    queue: VecDeque<(String, String)>,
    introspected: bool,
    operations: usize,
}

impl GraphqlWork {
    fn request(&self, body: &str) -> Vec<u8> {
        let host = match self.url.port() {
            Some(port) => format!("{}:{port}", self.url.host_str().unwrap_or_default()),
            None => self.url.host_str().unwrap_or_default().to_string(),
        };
        let path = &self.url[Position::BeforePath..Position::AfterQuery];
        format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: KRYPTON graphql\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }
}

impl JobWork for GraphqlWork {
    fn next(&mut self) -> Option<Planned> {
        let (label, body) = if self.introspected {
            self.queue.pop_front()?
        } else {
            self.introspected = true;
            (
                "introspection".to_string(),
                body(Some("IntrospectionQuery"), INTROSPECTION, &json!({})),
            )
        };
        Some(Planned {
            target: self.url.origin().ascii_serialization(),
            request: self.request(&body),
            payloads: vec![label],
            role: self.role.clone(),
            inspect: None,
        })
    }

    fn total(&self) -> u64 {
        1 + self.operations as u64
    }

    fn inspector(&self) -> Inspector {
        Arc::new(|_| (Vec::new(), Vec::new()))
    }

    fn finished(&mut self, result: &mut JobResult, _url: &str, response: &[u8]) {
        if result.payloads.first().map(String::as_str) != Some("introspection") {
            return;
        }
        let (_, raw) = split_message(response);
        let text = crate::scanner::response_text(response);
        let parsed = serde_json::from_str::<Value>(text.trim())
            .or_else(|_| serde_json::from_slice::<Value>(raw));
        let Some(schema) = parsed.ok().as_ref().and_then(Schema::parse) else {
            return;
        };
        for (name, query, variables) in schema.operations(self.mutations) {
            self.queue
                .push_back((name.clone(), body(Some(&name), &query, &variables)));
        }
        self.operations = self.queue.len();
    }
}

impl Krypton {
    /// Checks a GraphQL run and records it as a job: introspection, then
    /// one operation for each field. Run it with [`StartedJob::run`].
    /// Mutations change data, so they are only sent when asked for, and
    /// MCP clients cannot start one.
    pub fn start_graphql(
        &self,
        actor: &Actor,
        name: &str,
        spec: &GraphqlSpec,
        limits: JobLimits,
        options: ClientOptions,
    ) -> Result<StartedJob> {
        if matches!(actor, Actor::Mcp(_)) {
            return Err(AppError::NotPermitted(
                "MCP clients cannot start a GraphQL run".into(),
            ));
        }
        if let Some(role) = &spec.role {
            self.role(actor, role)?;
        }
        let url = Url::parse(spec.url.trim())
            .map_err(|e| AppError::Invalid(format!("`{}` is not a URL: {e}", spec.url)))?;
        let decision = self.scope()?.evaluate_url(url.as_str())?;
        if !decision.is_in_scope() {
            return Err(AppError::Invalid(format!(
                "{url} is out of scope: {}",
                decision.explanation
            )));
        }
        let work = GraphqlWork {
            url: url.clone(),
            role: spec.role.clone(),
            mutations: spec.include_mutations,
            queue: VecDeque::new(),
            introspected: false,
            operations: 0,
        };
        let name = if name.trim().is_empty() {
            format!("GraphQL operations for {url}")
        } else {
            name.trim().to_string()
        };
        let plan = JobPlan {
            kind: "graphql",
            name,
            source: Source::Crawler,
            target: url.to_string(),
            spec: serde_json::to_string(spec).map_err(|e| AppError::Invalid(e.to_string()))?,
            work: Box::new(work),
            settle: None,
        };
        self.start_job(actor, plan, limits, options)
    }
}

/// Whether a request is a GraphQL operation that only reads: a JSON body
/// whose `query` is not a mutation. Such a POST is as safe to scan as a
/// GET.
pub(crate) fn is_graphql_read(request: &[u8]) -> bool {
    let (_, body) = split_message(request);
    let Ok(value) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    let Some(query) = value.get("query").and_then(Value::as_str) else {
        return false;
    };
    let start = query.trim_start();
    (start.starts_with("query") || start.starts_with('{')) && !WRITES.is_match(query)
}

/// An operation that changes data or subscribes, at the top level of a
/// GraphQL document: at the start, or after another operation ends.
static WRITES: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r"(?:^|\})\s*(?:mutation|subscription)\b").expect("pattern")
});

#[cfg(test)]
mod tests {
    use super::*;

    fn named(kind: &str, name: &str) -> Value {
        json!({ "kind": kind, "name": name, "ofType": null })
    }

    fn non_null(inner: Value) -> Value {
        json!({ "kind": "NON_NULL", "name": null, "ofType": inner })
    }

    fn schema() -> Value {
        json!({ "data": { "__schema": {
            "queryType": { "name": "Query" },
            "mutationType": { "name": "Mutation" },
            "types": [
                { "kind": "OBJECT", "name": "Query", "fields": [
                    { "name": "user", "args": [
                        { "name": "id", "type": non_null(named("SCALAR", "ID")) }
                    ], "type": named("OBJECT", "User") },
                    { "name": "search", "args": [
                        { "name": "q", "type": named("SCALAR", "String") },
                        { "name": "order", "type": named("ENUM", "Order") }
                    ], "type": json!({ "kind": "LIST", "name": null, "ofType": named("OBJECT", "User") }) },
                    { "name": "version", "args": [], "type": named("SCALAR", "String") }
                ]},
                { "kind": "OBJECT", "name": "Mutation", "fields": [
                    { "name": "rename", "args": [
                        { "name": "input", "type": non_null(named("INPUT_OBJECT", "Rename")) }
                    ], "type": named("OBJECT", "User") }
                ]},
                { "kind": "OBJECT", "name": "User", "fields": [
                    { "name": "id", "args": [], "type": named("SCALAR", "ID") },
                    { "name": "name", "args": [], "type": named("SCALAR", "String") },
                    { "name": "friends", "args": [], "type": json!({ "kind": "LIST", "name": null, "ofType": named("OBJECT", "User") }) }
                ]},
                { "kind": "ENUM", "name": "Order", "enumValues": [ { "name": "NEWEST" } ] },
                { "kind": "INPUT_OBJECT", "name": "Rename", "inputFields": [
                    { "name": "id", "type": non_null(named("SCALAR", "ID")) },
                    { "name": "name", "type": named("SCALAR", "String") }
                ]}
            ]
        }}})
    }

    #[test]
    fn operations_follow_the_schema() {
        let schema = Schema::parse(&schema()).expect("schema");
        let reads = schema.operations(false);
        let queries: Vec<&str> = reads.iter().map(|(_, q, _)| q.as_str()).collect();
        assert_eq!(
            queries,
            [
                "query krypton_user($id: ID!) { user(id: $id) { id name } }",
                "query krypton_search($q: String, $order: Order) { search(q: $q, order: $order) { id name } }",
                "query krypton_version { version }",
            ]
        );
        assert_eq!(reads[1].2, json!({ "q": "krypton", "order": "NEWEST" }));

        let all = schema.operations(true);
        assert_eq!(all.len(), 4);
        assert_eq!(
            all[3].1,
            "mutation krypton_rename($input: Rename!) { rename(input: $input) { id name } }"
        );
        assert_eq!(
            all[3].2,
            json!({ "input": { "id": "1", "name": "krypton" } })
        );
    }

    #[test]
    fn graphql_reads_are_safe_to_scan() {
        let read = b"POST /graphql HTTP/1.1\r\n\r\n{\"query\":\"query q { me { id } }\"}";
        let short = b"POST /graphql HTTP/1.1\r\n\r\n{\"query\":\"{ me { id } }\"}";
        let write = b"POST /graphql HTTP/1.1\r\n\r\n{\"query\":\"mutation m { delete(id: 1) }\"}";
        assert!(is_graphql_read(read));
        assert!(is_graphql_read(short));
        assert!(!is_graphql_read(write));
        let introspection = format!(
            "POST /graphql HTTP/1.1\r\n\r\n{}",
            body(None, INTROSPECTION, &json!({}))
        );
        assert!(
            is_graphql_read(introspection.as_bytes()),
            "mutationType is not a mutation"
        );
        let both = b"POST /graphql HTTP/1.1\r\n\r\n{\"query\":\"query a { x } mutation b { y }\"}";
        assert!(!is_graphql_read(both));
        assert!(!is_graphql_read(b"POST /x HTTP/1.1\r\n\r\nid=1"));
    }
}
