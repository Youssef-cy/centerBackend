package com.abdullah.jwtImpl.controller;

import com.abdullah.jwtImpl.dto.response.ResponseDto;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.HashMap;
import java.util.Map;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/v1")
@Tag(name = "RBAC Demo & Verification", description = "Endpoints demonstrating Role-Based Access Control with @PreAuthorize and requestMatchers")
public class RoleDemoController {

    private Map<String, Object> buildUserContextResponse(String message) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        Map<String, Object> responseData = new HashMap<>();
        responseData.put("message", message);
        if (auth != null) {
            responseData.put("username", auth.getName());
            responseData.put("authorities", auth.getAuthorities().stream()
                    .map(GrantedAuthority::getAuthority)
                    .collect(Collectors.toList()));
        }
        return responseData;
    }

    // --- URL Pattern Protected Endpoints (Configured in SecurityConfig requestMatchers & @PreAuthorize) ---

    @GetMapping("/admin/dashboard")
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Admin Dashboard", description = "Accessible only by users with ADMIN role", security = @SecurityRequirement(name = "BearerAuth"))
    public ResponseEntity<ResponseDto<Map<String, Object>>> adminDashboard() {
        return ResponseEntity.ok(
                ResponseDto.<Map<String, Object>>builder()
                        .status(HttpStatus.OK.value())
                        .message("Admin access granted")
                        .data(buildUserContextResponse("Welcome to the Admin Dashboard"))
                        .build()
        );
    }

    @GetMapping("/teacher/dashboard")
    @PreAuthorize("hasAnyRole('TEACHER', 'ADMIN')")
    @Operation(summary = "Teacher Dashboard", description = "Accessible by TEACHER and ADMIN roles", security = @SecurityRequirement(name = "BearerAuth"))
    public ResponseEntity<ResponseDto<Map<String, Object>>> teacherDashboard() {
        return ResponseEntity.ok(
                ResponseDto.<Map<String, Object>>builder()
                        .status(HttpStatus.OK.value())
                        .message("Teacher access granted")
                        .data(buildUserContextResponse("Welcome to the Teacher Dashboard"))
                        .build()
        );
    }

    @GetMapping("/assistant/dashboard")
    @PreAuthorize("hasAnyRole('ASSISTANT', 'ASSESTANT', 'ADMIN')")
    @Operation(summary = "Assistant Dashboard", description = "Accessible by ASSISTANT and ADMIN roles", security = @SecurityRequirement(name = "BearerAuth"))
    public ResponseEntity<ResponseDto<Map<String, Object>>> assistantDashboard() {
        return ResponseEntity.ok(
                ResponseDto.<Map<String, Object>>builder()
                        .status(HttpStatus.OK.value())
                        .message("Assistant access granted")
                        .data(buildUserContextResponse("Welcome to the Assistant Dashboard"))
                        .build()
        );
    }

    @GetMapping("/student/dashboard")
    @PreAuthorize("hasAnyRole('STUDENT', 'ADMIN')")
    @Operation(summary = "Student Dashboard", description = "Accessible by STUDENT and ADMIN roles", security = @SecurityRequirement(name = "BearerAuth"))
    public ResponseEntity<ResponseDto<Map<String, Object>>> studentDashboard() {
        return ResponseEntity.ok(
                ResponseDto.<Map<String, Object>>builder()
                        .status(HttpStatus.OK.value())
                        .message("Student access granted")
                        .data(buildUserContextResponse("Welcome to the Student Dashboard"))
                        .build()
        );
    }

    // --- Method-Level (@PreAuthorize) Protected Endpoints under /demo ---

    @GetMapping("/demo/public")
    @Operation(summary = "Public Demo", description = "Accessible by anyone without authentication")
    public ResponseEntity<ResponseDto<String>> publicEndpoint() {
        return ResponseEntity.ok(
                ResponseDto.<String>builder()
                        .status(HttpStatus.OK.value())
                        .message("Public content")
                        .data("This endpoint is publicly accessible without any credentials.")
                        .build()
        );
    }

    @GetMapping("/demo/authenticated")
    @PreAuthorize("isAuthenticated()")
    @Operation(summary = "Any Authenticated User", description = "Accessible by any authenticated user regardless of role", security = @SecurityRequirement(name = "BearerAuth"))
    public ResponseEntity<ResponseDto<Map<String, Object>>> authenticatedEndpoint() {
        return ResponseEntity.ok(
                ResponseDto.<Map<String, Object>>builder()
                        .status(HttpStatus.OK.value())
                        .message("Authenticated user access granted")
                        .data(buildUserContextResponse("Access granted for authenticated user"))
                        .build()
        );
    }

    @GetMapping("/demo/admin-only")
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Strictly Admin Only", description = "Method-level security: only ADMIN role allowed", security = @SecurityRequirement(name = "BearerAuth"))
    public ResponseEntity<ResponseDto<Map<String, Object>>> adminOnly() {
        return ResponseEntity.ok(
                ResponseDto.<Map<String, Object>>builder()
                        .status(HttpStatus.OK.value())
                        .message("Strictly Admin content")
                        .data(buildUserContextResponse("Privileged Admin operation completed"))
                        .build()
        );
    }

    @GetMapping("/demo/teacher-only")
    @PreAuthorize("hasRole('TEACHER')")
    @Operation(summary = "Strictly Teacher Only", description = "Method-level security: only TEACHER role allowed", security = @SecurityRequirement(name = "BearerAuth"))
    public ResponseEntity<ResponseDto<Map<String, Object>>> teacherOnly() {
        return ResponseEntity.ok(
                ResponseDto.<Map<String, Object>>builder()
                        .status(HttpStatus.OK.value())
                        .message("Strictly Teacher content")
                        .data(buildUserContextResponse("Privileged Teacher operation completed"))
                        .build()
        );
    }

    @GetMapping("/demo/assistant-only")
    @PreAuthorize("hasAnyRole('ASSISTANT', 'ASSESTANT')")
    @Operation(summary = "Strictly Assistant Only", description = "Method-level security: only ASSISTANT role allowed", security = @SecurityRequirement(name = "BearerAuth"))
    public ResponseEntity<ResponseDto<Map<String, Object>>> assistantOnly() {
        return ResponseEntity.ok(
                ResponseDto.<Map<String, Object>>builder()
                        .status(HttpStatus.OK.value())
                        .message("Strictly Assistant content")
                        .data(buildUserContextResponse("Privileged Assistant operation completed"))
                        .build()
        );
    }

    @GetMapping("/demo/student-only")
    @PreAuthorize("hasRole('STUDENT')")
    @Operation(summary = "Strictly Student Only", description = "Method-level security: only STUDENT role allowed", security = @SecurityRequirement(name = "BearerAuth"))
    public ResponseEntity<ResponseDto<Map<String, Object>>> studentOnly() {
        return ResponseEntity.ok(
                ResponseDto.<Map<String, Object>>builder()
                        .status(HttpStatus.OK.value())
                        .message("Strictly Student content")
                        .data(buildUserContextResponse("Privileged Student operation completed"))
                        .build()
        );
    }
}
