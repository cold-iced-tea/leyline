use proc_macro::TokenStream;
#[proc_macro_attribute]
pub fn test(_a: TokenStream, item: TokenStream) -> TokenStream { item }
