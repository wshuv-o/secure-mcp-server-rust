//! Security core for `secure-mcp`: token verification, per-tool policy and output redaction.
//!
//! Plain Rust (usable and tested on its own), with Python bindings behind the `python` feature.

pub mod jwt;
pub mod policy;
pub mod redact;

#[cfg(feature = "python")]
mod py {
    use super::{jwt, policy, redact};
    use pyo3::create_exception;
    use pyo3::exceptions::{PyException, PyValueError};
    use pyo3::prelude::*;
    use pyo3::types::PyDict;
    use std::collections::BTreeMap;

    create_exception!(
        _core,
        TokenRejected,
        PyException,
        "Access token refused; args are (code, detail)."
    );

    #[pyclass(name = "Verifier", module = "secure_mcp._core")]
    struct PyVerifier(jwt::Verifier);

    #[pymethods]
    impl PyVerifier {
        #[new]
        fn new(audience: String) -> Self {
            PyVerifier(jwt::Verifier::new(audience))
        }

        #[pyo3(signature = (issuer, jwks_json, algorithms, leeway = 30, max_lifetime = 900))]
        fn add_issuer(
            &mut self,
            issuer: String,
            jwks_json: &str,
            algorithms: Vec<String>,
            leeway: i64,
            max_lifetime: i64,
        ) -> PyResult<usize> {
            let algs: Vec<&str> = algorithms.iter().map(String::as_str).collect();
            self.0
                .add_issuer(issuer, jwks_json, &algs, leeway, max_lifetime)
                .map_err(|e| PyValueError::new_err(e.0))
        }

        fn set_keys(&mut self, issuer: &str, jwks_json: &str) -> PyResult<usize> {
            self.0
                .set_keys(issuer, jwks_json)
                .map_err(|e| PyValueError::new_err(e.0))
        }

        fn has_key(&self, issuer: &str, kid: &str) -> bool {
            self.0.has_key(issuer, kid)
        }

        fn verify<'py>(
            &self,
            py: Python<'py>,
            token: &str,
            now: i64,
        ) -> PyResult<Bound<'py, PyDict>> {
            let c = self.0.verify(token, now).map_err(|e| {
                let detail = match &e {
                    jwt::TokenError::MissingClaim(name) => (*name).to_string(),
                    _ => String::new(),
                };
                TokenRejected::new_err((e.code(), detail))
            })?;
            let d = PyDict::new(py);
            d.set_item("iss", c.iss)?;
            d.set_item("sub", c.sub)?;
            d.set_item("client_id", c.client_id)?;
            d.set_item("scopes", c.scopes)?;
            d.set_item("exp", c.exp)?;
            d.set_item("iat", c.iat)?;
            d.set_item("jti", c.jti)?;
            Ok(d)
        }
    }

    #[pyclass(name = "Policy", module = "secure_mcp._core")]
    struct PyPolicy(policy::Policy);

    #[pymethods]
    impl PyPolicy {
        #[staticmethod]
        fn from_toml(text: &str) -> PyResult<Self> {
            policy::Policy::from_toml(text)
                .map(PyPolicy)
                .map_err(PyValueError::new_err)
        }

        /// Returns (allowed, reason, detail). `args_json` is the call's arguments as JSON.
        fn authorize(
            &self,
            tool: &str,
            scopes: Vec<String>,
            args_json: &str,
        ) -> (bool, &'static str, String) {
            let args: serde_json::Value = match serde_json::from_str(args_json) {
                Ok(v) => v,
                Err(_) => return (false, "bad_arguments", String::new()),
            };
            let d = self.0.authorize(tool, &scopes, &args);
            (d.allowed, d.reason, d.detail)
        }

        fn visible_tools(&self, scopes: Vec<String>) -> Vec<String> {
            self.0.visible_tools(&scopes)
        }

        fn tool_names(&self) -> Vec<String> {
            self.0.tool_names()
        }

        #[getter]
        fn pii_scope(&self) -> Option<String> {
            self.0.pii_scope().map(String::from)
        }
    }

    #[pyfunction(name = "redact")]
    fn py_redact(text: &str, reveal_pii: bool) -> (String, BTreeMap<String, usize>) {
        redact::redact(text, reveal_pii)
    }

    /// The redaction patterns, so the Python reference implementation can be checked against them.
    #[pyfunction]
    fn redaction_patterns() -> Vec<(&'static str, bool, &'static str)> {
        redact::PATTERNS.to_vec()
    }

    #[pymodule]
    fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_class::<PyVerifier>()?;
        m.add_class::<PyPolicy>()?;
        m.add_function(wrap_pyfunction!(py_redact, m)?)?;
        m.add_function(wrap_pyfunction!(redaction_patterns, m)?)?;
        m.add("TokenRejected", m.py().get_type::<TokenRejected>())?;
        Ok(())
    }
}
