# EgressGateway

An example of egress implementation in Rust.

This example includes
- forwarding http request
- tunneling https request
- intercepting with TLS

Dependencies:
```toml
[dependencies]
tokio = {version = "1.46.1" , features = ["full"] }
anyhow = "1.0.98"
futures = "0.3.31"
tokio-rustls = { version = "0.26", default-features = false, features = ["aws_lc_rs", "tls12"] }
bytes = "1"
http = "1"
http-body-util = "0.1"
hyper = { version = "1", features = ["client", "http1", "server"] }
hyper-util = { version = "0.1", features = ["tokio"] }
rcgen = { version = "0.14", default-features = false, features = ["aws_lc_rs", "pem"] }
webpki-roots = "1"
```

To run the example, 
1. run `main`
2. set up `http_proxy`, `https_proxy`, `HTTP_PROXY`, `HTTPS_PROXY`
   ```
   export http_proxy="http://127.0.0.1:3124"
   export https_proxy="http://127.0.0.1:3124"
    
   export HTTP_PROXY="http://127.0.0.1:3124"
   export HTTPS_PROXY="http://127.0.0.1:3124"
   ```
4. Trust the custom CA, for example `curl --cacert /path_to/ca.pem https://www.example.com`

For more details, please refer to my blog [Egress Proxy With Rust From Scratch](https://medium.com/@itsuki.enjoy/egress-proxy-with-rust-from-scratch-forward-plain-to-tunnel-to-intercept-tls-2cfe958206a8)
