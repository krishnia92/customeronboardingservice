import ballerina/crypto;
import ballerina/http;
import ballerina/io;

listener http:Listener httpDefaultListener = new (port = 9090);

service /webhookservice on httpDefaultListener {

    resource function post wso2webhook(http:Request request) returns http:Ok|http:Unauthorized|error {

        // Get the signature header
        string x\-wso2\-event\-signature = check request.getHeader("x-wso2-event-signature");

        // Get raw payload bytes for HMAC verification
        byte[] payloadBytes = check request.getBinaryPayload();
        string payloadString = check string:fromBytes(payloadBytes);

        // Get secret from config
        byte[] secretBytes = webhookSecret.toBytes();

        // Compute HMAC-SHA256
        byte[] computedHmac = check crypto:hmacSha256(payloadBytes, secretBytes);
        string computedSignature = "sha256=" + computedHmac.toBase16();

        // Verify signature
        if computedSignature != x\-wso2\-event\-signature {
            io:println("❌ Invalid signature. Webhook rejected.");
            return http:UNAUTHORIZED;
        }

        io:println("✓ Signature verified successfully.");

        // Parse webhook payload from bytes (already converted above)
        json webhookPayload = check payloadString.fromJsonString();
        Wso2WebhookPayload wso2Payload = check webhookPayload.cloneWithType();

        io:println("Received WSO2 Identity Server webhook");
        io:println("Issuer: ", wso2Payload.iss);
        io:println("Event ID: ", wso2Payload.jti);

        // Determine event type from events map
        string[] eventKeys = wso2Payload.events.keys();
        foreach string eventKey in eventKeys {
            io:println("Event Type: ", eventKey);

            Wso2Event? wso2Event = wso2Payload.events[eventKey];

            if wso2Event is () {
                continue;
            }

            if eventKey == "https://schemas.identity.wso2.org/events/user/event-type/loginSuccess" {
                LoginSuccessEvent loginSuccessEvent = check wso2Event.ensureType();
                io:println("Processing Login Success Event");
                io:println("User ID: ", loginSuccessEvent.user.id);
                io:println("Organization: ", loginSuccessEvent.organization.name);
                io:println("Application: ", loginSuccessEvent.application.name);
                io:println("Authentication Methods: ", loginSuccessEvent.authenticationMethods);

                Claim[]? loginUserClaims = loginSuccessEvent.user.claims;
                if loginUserClaims is Claim[] {
                    foreach Claim loginClaim in loginUserClaims {
                        io:println("Claim - ", loginClaim.uri, ": ", loginClaim.value);
                    }
                }
            } else if eventKey == "https://schemas.identity.wso2.org/events/user/event-type/userProfileUpdated" {
                UserProfileUpdatedEvent userProfileUpdatedEvent = check wso2Event.ensureType();
                io:println("Processing User Profile Updated Event");
                io:println("Initiator Type: ", userProfileUpdatedEvent.initiatorType);
                io:println("Action: ", userProfileUpdatedEvent.action);
                io:println("User ID: ", userProfileUpdatedEvent.user.id);
                io:println("Organization: ", userProfileUpdatedEvent.organization.name);

                Claim[]? addedClaims = userProfileUpdatedEvent.user.addedClaims;
                if addedClaims is Claim[] {
                    io:println("Added Claims:");
                    foreach Claim addedClaim in addedClaims {
                        io:println("  Claim - ", addedClaim.uri, ": ", addedClaim.value);
                    }
                }

                Claim[]? updatedClaims = userProfileUpdatedEvent.user.updatedClaims;
                if updatedClaims is Claim[] {
                    io:println("Updated Claims:");
                    foreach Claim updatedClaim in updatedClaims {
                        io:println("  Claim - ", updatedClaim.uri, ": ", updatedClaim.value);
                    }
                }
            } else if eventKey == "https://schemas.identity.wso2.org/events/user/event-type/userCreated" {
                UserCreatedEvent userCreatedEvent = check wso2Event.ensureType();
                io:println("Processing User Created Event");
                io:println("Initiator Type: ", userCreatedEvent.initiatorType);
                io:println("Action: ", userCreatedEvent.action);
                io:println("User ID: ", userCreatedEvent.user.id);
                io:println("Organization: ", userCreatedEvent.organization.name);

                Claim[]? createdUserClaims = userCreatedEvent.user.claims;
                if createdUserClaims is Claim[] {
                    foreach Claim createdClaim in createdUserClaims {
                        io:println("Claim - ", createdClaim.uri, ": ", createdClaim.value);
                    }
                }
            } else if eventKey == "https://schemas.identity.wso2.org/events/user/event-type/userEnabled" {
                UserEnabledEvent userEnabledEvent = check wso2Event.ensureType();
                io:println("Processing User Enabled Event");
                io:println("Initiator Type: ", userEnabledEvent.initiatorType);
                io:println("User ID: ", userEnabledEvent.user.id);
                io:println("Organization: ", userEnabledEvent.organization.name);

                Claim[]? enabledUserClaims = userEnabledEvent.user.claims;
                if enabledUserClaims is Claim[] {
                    foreach Claim enabledClaim in enabledUserClaims {
                        io:println("Claim - ", enabledClaim.uri, ": ", enabledClaim.value);
                    }
                }
            } else if eventKey == "https://schemas.identity.wso2.org/events/user/event-type/userDisabled" {
                UserDisabledEvent userDisabledEvent = check wso2Event.ensureType();
                io:println("Processing User Disabled Event");
                io:println("Initiator Type: ", userDisabledEvent.initiatorType);
                io:println("User ID: ", userDisabledEvent.user.id);
                io:println("Organization: ", userDisabledEvent.organization.name);

                Claim[]? disabledUserClaims = userDisabledEvent.user.claims;
                if disabledUserClaims is Claim[] {
                    foreach Claim disabledClaim in disabledUserClaims {
                        io:println("Claim - ", disabledClaim.uri, ": ", disabledClaim.value);
                    }
                }
            } else if eventKey == "https://schemas.identity.wso2.org/events/user/event-type/userDeleted" {
                UserDeletedEvent userDeletedEvent = check wso2Event.ensureType();
                io:println("Processing User Deleted Event");
                io:println("Initiator Type: ", userDeletedEvent.initiatorType);
                io:println("User ID: ", userDeletedEvent.user.id);
                io:println("Organization: ", userDeletedEvent.organization.name);

                Claim[]? deletedUserClaims = userDeletedEvent.user.claims;
                if deletedUserClaims is Claim[] {
                    foreach Claim deletedClaim in deletedUserClaims {
                        io:println("Claim - ", deletedClaim.uri, ": ", deletedClaim.value);
                    }
                }
            } else if eventKey == "https://schemas.identity.wso2.org/events/user/event-type/userAccountLocked" {
                UserAccountLockedEvent userAccountLockedEvent = check wso2Event.ensureType();
                io:println("Processing User Account Locked Event");
                io:println("User ID: ", userAccountLockedEvent.user.id);
                io:println("Organization: ", userAccountLockedEvent.organization.name);

                Claim[]? lockedUserClaims = userAccountLockedEvent.user.claims;
                if lockedUserClaims is Claim[] {
                    foreach Claim lockedClaim in lockedUserClaims {
                        io:println("Claim - ", lockedClaim.uri, ": ", lockedClaim.value);
                    }
                }
            } else if eventKey == "https://schemas.identity.wso2.org/events/user/event-type/userAccountUnlocked" {
                UserAccountUnlockedEvent userAccountUnlockedEvent = check wso2Event.ensureType();
                io:println("Processing User Account Unlocked Event");
                io:println("User ID: ", userAccountUnlockedEvent.user.id);
                io:println("Organization: ", userAccountUnlockedEvent.organization.name);

                Claim[]? unlockedUserClaims = userAccountUnlockedEvent.user.claims;
                if unlockedUserClaims is Claim[] {
                    foreach Claim unlockedClaim in unlockedUserClaims {
                        io:println("Claim - ", unlockedClaim.uri, ": ", unlockedClaim.value);
                    }
                }
            } else {
                io:println("Unknown event type: ", eventKey);
            }
        }

        return http:OK;
    }

    resource function post useronboarding(@http:Payload ScimUserPayload userPayload) returns http:Ok|error {
        io:println("Received User Onboarding Request");
        io:println("Username: ", userPayload.userName);
        
        ScimName? userName = userPayload.name;
        if userName is ScimName {
            io:println("Given Name: ", userName.givenName);
            io:println("Family Name: ", userName.familyName);
        }
        
        string? userPassword = userPayload.password;
        if userPassword is string {
            io:println("Password: ", userPassword);
        }
        
        ScimEmail[]|string[]? userEmails = userPayload.emails;
        if userEmails is ScimEmail[] {
            io:println("Emails:");
            foreach ScimEmail email in userEmails {
                string emailType = email.'type ?: "primary";
                io:println("  Type: ", emailType, ", Value: ", email.value);
            }
        } else if userEmails is string[] {
            io:println("Emails:");
            foreach string email in userEmails {
                io:println("  Type: primary, Value: ", email);
            }
        }
        
        ScimEnterpriseUser? enterpriseUser = userPayload.urn\:ietf\:params\:scim\:schemas\:extension\:enterprise\:2\.0\:User;
        if enterpriseUser is ScimEnterpriseUser {
            string? employeeNumber = enterpriseUser.employeeNumber;
            if employeeNumber is string {
                io:println("Employee Number: ", employeeNumber);
            }
            
            ScimManager? manager = enterpriseUser.manager;
            if manager is ScimManager {
                io:println("Manager: ", manager.value);
            }
            
            string? organization = enterpriseUser.organization;
            if organization is string {
                io:println("Organization: ", organization);
            }
        }
        
        string[]? userSchemas = userPayload.schemas;
        if userSchemas is string[] {
            io:println("Schemas: ", userSchemas);
        }
        
        return http:OK;
    }
}
