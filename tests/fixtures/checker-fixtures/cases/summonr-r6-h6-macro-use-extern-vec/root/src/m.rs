use rusqlite::named_params as json;
use rusqlite::named_params as vec;
pub fn f() {
    let _ = vec!("data/x.txt");
    let _ = json!("data/x.txt");
}
