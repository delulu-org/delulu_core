//! High-performance DOM & Cheerio bridge powered by Servo's `scraper` / `html5ever`.
//!
//! Provides native DOM parsing and CSS selector matching directly to sandboxed
//! JavaScript code without shipping large Node.js DOM packages inside JS bundles.

use rquickjs::{prelude::*, Ctx, Result};
use scraper::{Html, Selector};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

static DOC_COUNTER: AtomicUsize = AtomicUsize::new(1);
const MAX_CACHED_DOCUMENTS: usize = 16;

struct CachedElement {
    node_id: ego_tree::NodeId,
    text: String,
    html: String,
    attrs: HashMap<String, String>,
}

struct DomStore {
    documents: HashMap<String, Html>,
    elements: HashMap<String, CachedElement>,
    order: Vec<String>,
    elem_counter: usize,
}

impl DomStore {
    fn new() -> Self {
        Self {
            documents: HashMap::new(),
            elements: HashMap::new(),
            order: Vec::new(),
            elem_counter: 0,
        }
    }

    fn next_elem_id(&mut self, doc_id: &str) -> String {
        self.elem_counter += 1;
        format!("{doc_id}:e{}", self.elem_counter)
    }

    fn insert_doc(&mut self, id: String, doc: Html) {
        // Bounded LRU cache (up to 16 documents per session)
        if self.order.len() >= MAX_CACHED_DOCUMENTS {
            let oldest = self.order.remove(0);
            self.documents.remove(&oldest);
            let prefix = format!("{oldest}:");
            self.elements.retain(|k, _| !k.starts_with(&prefix));
        }
        self.order.push(id.clone());
        self.documents.insert(id, doc);
    }
}

/// Registers native Cheerio / DOM inspection functions in the QuickJS context.
pub fn register_dom<'js>(ctx: &Ctx<'js>) -> Result<()> {
    let store = Arc::new(Mutex::new(DomStore::new()));
    let global = ctx.globals();

    // 1. __cheerio_load(html_str) -> doc_id
    let s_load = store.clone();
    global.set(
        "__cheerio_load",
        Func::from(move |html_str: String| -> String {
            let id_num = DOC_COUNTER.fetch_add(1, Ordering::Relaxed);
            let doc_id = format!("doc_{id_num}");
            let parsed = Html::parse_document(&html_str);
            if let Ok(mut lock) = s_load.lock() {
                lock.insert_doc(doc_id.clone(), parsed);
            }
            doc_id
        }),
    )?;

    // 2. __cheerio_select(doc_id, selector) -> json array of unique element ids
    let s_select = store.clone();
    global.set(
        "__cheerio_select",
        Func::from(move |doc_id: String, selector_str: String| -> String {
            let mut lock = match s_select.lock() {
                Ok(l) => l,
                Err(_) => return "[]".to_string(),
            };
            let doc = match lock.documents.get(&doc_id) {
                Some(d) => d.clone(),
                None => return "[]".to_string(),
            };
            let sel = match Selector::parse(&selector_str) {
                Ok(s) => s,
                Err(_) => return "[]".to_string(),
            };

            let mut ids = Vec::new();
            for el in doc.select(&sel) {
                let node_id = el.id();
                let mut attrs = HashMap::new();
                for (name, val) in el.value().attrs() {
                    attrs.insert(name.to_string(), val.to_string());
                }
                let text = el.text().collect::<Vec<_>>().join("");
                let html = el.html();
                let elem_id = lock.next_elem_id(&doc_id);
                lock.elements.insert(
                    elem_id.clone(),
                    CachedElement {
                        node_id,
                        text,
                        html,
                        attrs,
                    },
                );
                ids.push(elem_id);
            }
            serde_json::to_string(&ids).unwrap_or_else(|_| "[]".to_string())
        }),
    )?;

    // 3. __cheerio_find(doc_id, parent_id, selector) -> json array of descendant element ids
    let s_find = store.clone();
    global.set(
        "__cheerio_find",
        Func::from(
            move |doc_id: String, parent_id: String, selector_str: String| -> String {
                let mut lock = match s_find.lock() {
                    Ok(l) => l,
                    Err(_) => return "[]".to_string(),
                };
                let parent_node_id = match lock.elements.get(&parent_id) {
                    Some(cached) => cached.node_id,
                    None => return "[]".to_string(),
                };
                let doc = match lock.documents.get(&doc_id) {
                    Some(d) => d.clone(),
                    None => return "[]".to_string(),
                };
                let sel = match Selector::parse(&selector_str) {
                    Ok(s) => s,
                    Err(_) => return "[]".to_string(),
                };

                let parent_node = match doc.tree.get(parent_node_id) {
                    Some(n) => n,
                    None => return "[]".to_string(),
                };
                let parent_elem = match scraper::ElementRef::wrap(parent_node) {
                    Some(e) => e,
                    None => return "[]".to_string(),
                };

                let mut ids = Vec::new();
                // Scoped strictly to descendants of parent_elem
                for el in parent_elem.select(&sel) {
                    let node_id = el.id();
                    let mut attrs = HashMap::new();
                    for (name, val) in el.value().attrs() {
                        attrs.insert(name.to_string(), val.to_string());
                    }
                    let text = el.text().collect::<Vec<_>>().join("");
                    let html = el.html();
                    let elem_id = lock.next_elem_id(&doc_id);
                    lock.elements.insert(
                        elem_id.clone(),
                        CachedElement {
                            node_id,
                            text,
                            html,
                            attrs,
                        },
                    );
                    ids.push(elem_id);
                }
                serde_json::to_string(&ids).unwrap_or_else(|_| "[]".to_string())
            },
        ),
    )?;

    // 4. __cheerio_text(doc_id, element_ids_csv) -> string
    let s_text = store.clone();
    global.set(
        "__cheerio_text",
        Func::from(move |doc_id: String, element_ids_csv: String| -> String {
            let lock = match s_text.lock() {
                Ok(l) => l,
                Err(_) => return String::new(),
            };

            let ids: Vec<&str> = element_ids_csv
                .split(',')
                .filter(|s| !s.is_empty())
                .collect();
            if ids.is_empty() {
                if let Some(doc) = lock.documents.get(&doc_id) {
                    return doc.root_element().text().collect::<Vec<_>>().join("");
                }
                return String::new();
            }

            let mut texts = Vec::new();
            for id in ids {
                if let Some(cached) = lock.elements.get(id) {
                    texts.push(cached.text.clone());
                }
            }
            texts.join("")
        }),
    )?;

    // 5. __cheerio_html(doc_id, element_id) -> string
    let s_html = store.clone();
    global.set(
        "__cheerio_html",
        Func::from(move |doc_id: String, element_id: String| -> String {
            let lock = match s_html.lock() {
                Ok(l) => l,
                Err(_) => return String::new(),
            };
            if element_id.is_empty() {
                if let Some(doc) = lock.documents.get(&doc_id) {
                    return doc.html();
                }
                return String::new();
            }
            if let Some(cached) = lock.elements.get(&element_id) {
                return cached.html.clone();
            }
            String::new()
        }),
    )?;

    // 6. __cheerio_attr(doc_id, element_id, attr_name) -> string
    let s_attr = store.clone();
    global.set(
        "__cheerio_attr",
        Func::from(
            move |_doc_id: String, element_id: String, attr_name: String| -> String {
                let lock = match s_attr.lock() {
                    Ok(l) => l,
                    Err(_) => return "__UNDEFINED__".to_string(),
                };

                if let Some(cached) = lock.elements.get(&element_id) {
                    if let Some(val) = cached.attrs.get(&attr_name) {
                        return val.clone();
                    }
                }
                "__UNDEFINED__".to_string()
            },
        ),
    )?;

    // 7. __cheerio_next and __cheerio_prev - Sibling element traversal
    let s_next = store.clone();
    global.set(
        "__cheerio_next",
        Func::from(move |doc_id: String, element_id: String| -> String {
            let mut lock = match s_next.lock() {
                Ok(l) => l,
                Err(_) => return "__NONE__".to_string(),
            };
            let node_id = match lock.elements.get(&element_id) {
                Some(c) => c.node_id,
                None => return "__NONE__".to_string(),
            };
            let doc = match lock.documents.get(&doc_id) {
                Some(d) => d.clone(),
                None => return "__NONE__".to_string(),
            };
            let node = match doc.tree.get(node_id) {
                Some(n) => n,
                None => return "__NONE__".to_string(),
            };
            let next_elem = match node.next_siblings().find_map(scraper::ElementRef::wrap) {
                Some(e) => e,
                None => return "__NONE__".to_string(),
            };

            let next_node_id = next_elem.id();
            let mut attrs = HashMap::new();
            for (name, val) in next_elem.value().attrs() {
                attrs.insert(name.to_string(), val.to_string());
            }
            let text = next_elem.text().collect::<Vec<_>>().join("");
            let html = next_elem.html();
            let next_id = lock.next_elem_id(&doc_id);
            lock.elements.insert(
                next_id.clone(),
                CachedElement {
                    node_id: next_node_id,
                    text,
                    html,
                    attrs,
                },
            );
            next_id
        }),
    )?;

    let s_prev = store.clone();
    global.set(
        "__cheerio_prev",
        Func::from(move |doc_id: String, element_id: String| -> String {
            let mut lock = match s_prev.lock() {
                Ok(l) => l,
                Err(_) => return "__NONE__".to_string(),
            };
            let node_id = match lock.elements.get(&element_id) {
                Some(c) => c.node_id,
                None => return "__NONE__".to_string(),
            };
            let doc = match lock.documents.get(&doc_id) {
                Some(d) => d.clone(),
                None => return "__NONE__".to_string(),
            };
            let node = match doc.tree.get(node_id) {
                Some(n) => n,
                None => return "__NONE__".to_string(),
            };
            let prev_elem = match node.prev_siblings().find_map(scraper::ElementRef::wrap) {
                Some(e) => e,
                None => return "__NONE__".to_string(),
            };

            let prev_node_id = prev_elem.id();
            let mut attrs = HashMap::new();
            for (name, val) in prev_elem.value().attrs() {
                attrs.insert(name.to_string(), val.to_string());
            }
            let text = prev_elem.text().collect::<Vec<_>>().join("");
            let html = prev_elem.html();
            let prev_id = lock.next_elem_id(&doc_id);
            lock.elements.insert(
                prev_id.clone(),
                CachedElement {
                    node_id: prev_node_id,
                    text,
                    html,
                    attrs,
                },
            );
            prev_id
        }),
    )?;

    // 8. __cheerio_details(doc_id, parent_id, selector) -> json array of { id, text, html, attrs }
    // High-performance atomic bulk extraction: eliminates dozens/hundreds of FFI calls per page
    let s_details = store.clone();
    global.set(
        "__cheerio_details",
        Func::from(
            move |doc_id: String, parent_id: String, selector_str: String| -> String {
                let mut lock = match s_details.lock() {
                    Ok(l) => l,
                    Err(_) => return "[]".to_string(),
                };
                let doc = match lock.documents.get(&doc_id) {
                    Some(d) => d.clone(),
                    None => return "[]".to_string(),
                };
                let sel = match Selector::parse(&selector_str) {
                    Ok(s) => s,
                    Err(_) => return "[]".to_string(),
                };

                let mut results = Vec::new();

                if parent_id.is_empty() {
                    for el in doc.select(&sel) {
                        let node_id = el.id();
                        let mut attrs = HashMap::new();
                        for (name, val) in el.value().attrs() {
                            attrs.insert(name.to_string(), val.to_string());
                        }
                        let text = el.text().collect::<Vec<_>>().join("");
                        let html = el.html();
                        let elem_id = lock.next_elem_id(&doc_id);
                        lock.elements.insert(
                            elem_id.clone(),
                            CachedElement {
                                node_id,
                                text: text.clone(),
                                html: html.clone(),
                                attrs: attrs.clone(),
                            },
                        );
                        results.push(serde_json::json!({
                            "id": elem_id,
                            "text": text,
                            "html": html,
                            "attrs": attrs,
                        }));
                    }
                } else if let Some(parent_node_id) =
                    lock.elements.get(&parent_id).map(|c| c.node_id)
                {
                    if let Some(parent_node) = doc.tree.get(parent_node_id) {
                        if let Some(parent_elem) = scraper::ElementRef::wrap(parent_node) {
                            for el in parent_elem.select(&sel) {
                                let node_id = el.id();
                                let mut attrs = HashMap::new();
                                for (name, val) in el.value().attrs() {
                                    attrs.insert(name.to_string(), val.to_string());
                                }
                                let text = el.text().collect::<Vec<_>>().join("");
                                let html = el.html();
                                let elem_id = lock.next_elem_id(&doc_id);
                                lock.elements.insert(
                                    elem_id.clone(),
                                    CachedElement {
                                        node_id,
                                        text: text.clone(),
                                        html: html.clone(),
                                        attrs: attrs.clone(),
                                    },
                                );
                                results.push(serde_json::json!({
                                    "id": elem_id,
                                    "text": text,
                                    "html": html,
                                    "attrs": attrs,
                                }));
                            }
                        }
                    }
                }

                serde_json::to_string(&results).unwrap_or_else(|_| "[]".to_string())
            },
        ),
    )?;

    Ok(())
}
