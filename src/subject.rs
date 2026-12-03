use laravel::auth::Authenticatable;
use serde_json::{Map, Value};

/// A user that tokens can be issued for.
///
/// The defaults use the user's [`auth_id`](Authenticatable::auth_id), which is a model's primary key, as the `sub`
/// claim, and add no custom claims, so most models need only an empty `impl`:
///
/// ```
/// # use laravel::auth::Authenticatable;
/// # use laravel::hash::PasswordHash;
/// use laravel_jwt::JwtSubject;
/// use serde_json::{Map, Value, json};
///
/// # #[derive(Clone)] pub struct User { id: u64, is_admin: bool }
/// # impl Authenticatable for User {
/// #     type Id = u64;
/// #     fn auth_id(&self) -> u64 { self.id }
/// #     fn auth_password(&self) -> Option<&PasswordHash> { None }
/// #     fn remember_token(&self) -> Option<&str> { None }
/// # }
/// impl JwtSubject for User {
///     fn jwt_custom_claims(&self) -> Map<String, Value> {
///         Map::from_iter([("admin".to_owned(), json!(self.is_admin))])
///     }
/// }
///
/// let user = User { id: 7, is_admin: true };
/// assert_eq!(user.jwt_identifier(), "7");
/// assert_eq!(user.jwt_custom_claims()["admin"], true);
/// ```
pub trait JwtSubject: Authenticatable {
    /// The `sub` claim. The guard reads it back as the user's [`Id`](Authenticatable::Id), so an override must
    /// still identify the user by that ID.
    fn jwt_identifier(&self) -> String {
        match serde_json::to_value(self.auth_id()) {
            Ok(Value::String(id)) => id,
            Ok(id) => id.to_string(),
            Err(_) => String::new(),
        }
    }

    /// Extra claims to add to the user's tokens. Claims named like a registered claim (`sub`, `iat`, `nbf`, `exp`,
    /// `jti`, `iss`, `aud`, `prv`) are ignored.
    fn jwt_custom_claims(&self) -> Map<String, Value> {
        Map::new()
    }
}
