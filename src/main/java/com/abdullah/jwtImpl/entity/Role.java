package com.abdullah.jwtImpl.entity;

public enum Role {
    ADMIN,
    ASSISTANT,
    TEACHER,
    STUDENT;

    public String getAuthority() {
        return "ROLE_" + this.name();
    }
}
