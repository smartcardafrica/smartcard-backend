use utoipa::OpenApi;

#[derive(OpenApi)]
#[openapi(
    info(
        title = "SmartCard API",
        version = "0.1.0",
        description = "SmartCard Africa backend HTTP API"
    ),
    paths(
        crate::controllers::auth::register_handler,
        crate::controllers::auth::verify_email_handler,
        crate::controllers::auth::resend_verification_handler,
        crate::controllers::hello::hello_handler,
        crate::controllers::health::live_handler,
        crate::controllers::health::ready_handler
    ),
    components(
        schemas(
            crate::models::message::MessageResponse,
            crate::models::message::HealthResponse,
            crate::error::ProblemDetails,
            crate::models::auth::RegisterRequest,
            crate::models::auth::VerifyEmailRequest,
            crate::models::auth::ResendVerificationRequest,
            crate::models::auth::AcceptedResponse,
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
        ),
        (
                 name = "auth",
                 description = "Account registration and email verification"
             ),
    )
)]
pub struct ApiDoc;
