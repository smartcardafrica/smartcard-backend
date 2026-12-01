use utoipa::OpenApi;

#[derive(OpenApi)]
#[openapi(
    info(
        title = "SmartCard API",
        version = "0.1.0",
        description = "SmartCard Africa backend HTTP API"
    ),
    paths(
        crate::controllers::hello::hello_handler,
        crate::controllers::health::live_handler,
        crate::controllers::health::ready_handler
    ),
    components(
        schemas(
            crate::models::message::MessageResponse,
            crate::models::message::HealthResponse,
            crate::error::ProblemDetails
        )
    ),
    tags(
        (
            name = "hello",
            description = "Greeting endpoints"
        ),
        (
            name = "health",
            description = "Application health endpoints"
        )
    )
)]
pub struct ApiDoc;
