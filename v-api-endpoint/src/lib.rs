// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use proc_macro::TokenStream;
use proc_macro2::{Span, TokenStream as TokenStream2, TokenTree};
use quote::quote;
use syn::{
    Error, FnArg, Ident, ItemFn, LitStr, Pat, Result,
    parse::{Parse, ParseStream},
    parse_macro_input, parse_quote,
};

/// The arguments of a dropshot endpoint along with the route that they declare
struct EndpointArgs {
    tokens: TokenStream2,
    route: LitStr,
}

impl Parse for EndpointArgs {
    fn parse(input: ParseStream) -> Result<Self> {
        let tokens: TokenStream2 = input.parse()?;
        let trees = tokens.clone().into_iter().collect::<Vec<_>>();
        let route = trees
            .windows(3)
            .find_map(|window| {
                if let [
                    TokenTree::Ident(key),
                    TokenTree::Punct(eq),
                    TokenTree::Literal(value),
                ] = window
                    && key == "path"
                    && eq.as_char() == '='
                {
                    syn::parse2::<LitStr>(TokenTree::Literal(value.clone()).into()).ok()
                } else {
                    None
                }
            })
            .ok_or_else(|| Error::new(Span::call_site(), "the endpoint must declare a path"))?;

        Ok(EndpointArgs { tokens, route })
    }
}

/// A dropshot handler function along with the name of its request context argument
struct Handler {
    item: ItemFn,
    context: Ident,
}

impl Parse for Handler {
    fn parse(input: ParseStream) -> Result<Self> {
        let item: ItemFn = input.parse()?;
        let context = item
            .sig
            .inputs
            .first()
            .and_then(|arg| match arg {
                FnArg::Typed(typed) => {
                    if let Pat::Ident(pat) = typed.pat.as_ref() {
                        Some(pat.ident.clone())
                    } else {
                        None
                    }
                }
                FnArg::Receiver(_) => None,
            })
            .ok_or_else(|| {
                Error::new(
                    item.sig.ident.span(),
                    "the first argument of the endpoint must be a named request context",
                )
            })?;

        Ok(Handler { item, context })
    }
}

/// Define a dropshot endpoint whose handler runs inside a request span
///
/// This accepts the same arguments as the dropshot endpoint attribute. The request span joins
/// the trace that the caller sent in a W3C `traceparent` header when the `otel` feature of
/// v-api is enabled.
#[proc_macro_attribute]
pub fn endpoint(attr: TokenStream, item: TokenStream) -> TokenStream {
    let args = parse_macro_input!(attr as EndpointArgs);
    let Handler { mut item, context } = parse_macro_input!(item as Handler);

    let tokens = &args.tokens;
    let route = &args.route;
    let block = &item.block;

    // The trace is started before the original body takes ownership of the request context.
    item.block = parse_quote! {{
        ::v_api::trace::RequestTrace::new(&#context, #route)
            .run(async move #block)
            .await
    }};

    quote! {
        #[::dropshot::endpoint { #tokens }]
        #item
    }
    .into()
}
