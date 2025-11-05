type Claim record {
    string uri;
    string value;
};

type Organization record {
    string id;
    string name;
    string orgHandle;
    int depth;
};

type User record {
    string id;
    Claim[]? claims = ();
    Organization organization;
    string ref;
    Claim[]? addedClaims = ();
    Claim[]? updatedClaims = ();
};

type Tenant record {
    string id;
    string name;
};

type UserStore record {
    string id;
    string name;
};

type Application record {
    string id;
    string name;
};

type LoginSuccessEvent record {
    User user;
    Tenant tenant;
    Organization organization;
    UserStore userStore;
    Application application;
    string[] authenticationMethods;
};

type UserCreatedEvent record {
    string initiatorType;
    User user;
    Tenant tenant;
    Organization organization;
    UserStore userStore;
    string action;
};

type UserProfileUpdatedEvent record {
    string initiatorType;
    User user;
    Tenant tenant;
    Organization organization;
    UserStore userStore;
    string action;
};

type UserEnabledEvent record {
    string initiatorType;
    User user;
    Tenant tenant;
    Organization organization;
    UserStore userStore;
};

type UserDisabledEvent record {
    string initiatorType;
    User user;
    Tenant tenant;
    Organization organization;
    UserStore userStore;
};

type UserDeletedEvent record {
    string initiatorType;
    User user;
    Tenant tenant;
    Organization organization;
    UserStore userStore;
};

type UserAccountLockedEvent record {
    User user;
    Tenant tenant;
    Organization organization;
    UserStore userStore;
};

type UserAccountUnlockedEvent record {
    User user;
    Tenant tenant;
    Organization organization;
    UserStore userStore;
};

type Wso2Event LoginSuccessEvent|UserCreatedEvent|UserProfileUpdatedEvent|UserEnabledEvent|UserDisabledEvent|UserDeletedEvent|UserAccountLockedEvent|UserAccountUnlockedEvent;

type Wso2WebhookPayload record {
    string iss;
    string jti;
    int iat;
    string rci;
    map<Wso2Event> events;
};

type ScimName record {
    string givenName;
    string familyName;
};

type ScimEmail record {
    string value;
    string 'type?;
};

type ScimManager record {
    string value;
};

type ScimEnterpriseUser record {
    string? employeeNumber = ();
    ScimManager? manager = ();
    string? organization = ();
};

type ScimUserPayload record {
    string[]? schemas = ();
    ScimName? name = ();
    string userName;
    string? password = ();
    (ScimEmail[]|string[])? emails = ();
    ScimEnterpriseUser? urn\:ietf\:params\:scim\:schemas\:extension\:enterprise\:2\.0\:User = ();
};
