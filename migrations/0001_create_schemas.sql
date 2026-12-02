CREATE SCHEMA platform;
CREATE SCHEMA iam;
CREATE SCHEMA identity;
CREATE SCHEMA commerce;
CREATE SCHEMA inventory;
CREATE SCHEMA production;
CREATE SCHEMA customer_service;
CREATE SCHEMA operations;
CREATE SCHEMA organizations;
CREATE SCHEMA engagement;

REVOKE ALL ON SCHEMA
    platform,
    iam,
    identity,
    commerce,
    inventory,
    production,
    customer_service,
    operations,
    organizations,
    engagement
FROM PUBLIC;

GRANT USAGE ON SCHEMA operations
    TO smartcard_api, smartcard_worker;