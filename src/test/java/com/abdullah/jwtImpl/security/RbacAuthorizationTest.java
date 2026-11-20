package com.abdullah.jwtImpl.security;

import com.abdullah.jwtImpl.entity.Role;
import com.abdullah.jwtImpl.entity.User;
import com.abdullah.jwtImpl.repository.UserRepository;
import com.abdullah.jwtImpl.service.JwtService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.cache.CacheManager;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.data.redis.connection.ReactiveRedisConnectionFactory;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@Import(RbacAuthorizationTest.MockRedisConfig.class)
public class RbacAuthorizationTest {

    @TestConfiguration
    static class MockRedisConfig {
        @Bean
        @Primary
        public RedisConnectionFactory redisConnectionFactory() {
            return mock(RedisConnectionFactory.class, withSettings().extraInterfaces(ReactiveRedisConnectionFactory.class));
        }

        @Bean
        @Primary
        public CacheManager cacheManager() {
            return mock(CacheManager.class);
        }
    }

    @Autowired
    private WebApplicationContext context;

    private MockMvc mockMvc;

    @Autowired
    private JwtService jwtService;

    @MockitoBean
    private UserRepository userRepository;

    @MockitoBean
    private RedisTemplate<String, Object> redisTemplate;

    @MockitoBean
    private StringRedisTemplate stringRedisTemplate;

    private String adminToken;
    private String teacherToken;
    private String assistantToken;
    private String studentToken;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders
                .webAppContextSetup(context)
                .apply(springSecurity())
                .build();

        User adminUser = User.builder().id(1L).name("admin").email("admin@test.com").password("pwd").role(Role.ADMIN).build();
        User teacherUser = User.builder().id(2L).name("teacher").email("teacher@test.com").password("pwd").role(Role.TEACHER).build();
        User assistantUser = User.builder().id(3L).name("assistant").email("assistant@test.com").password("pwd").role(Role.ASSISTANT).build();
        User studentUser = User.builder().id(4L).name("student").email("student@test.com").password("pwd").role(Role.STUDENT).build();

        when(userRepository.findById(1L)).thenReturn(Optional.of(adminUser));
        when(userRepository.findById(2L)).thenReturn(Optional.of(teacherUser));
        when(userRepository.findById(3L)).thenReturn(Optional.of(assistantUser));
        when(userRepository.findById(4L)).thenReturn(Optional.of(studentUser));

        when(userRepository.findByEmail("admin@test.com")).thenReturn(Optional.of(adminUser));
        when(userRepository.findByEmail("teacher@test.com")).thenReturn(Optional.of(teacherUser));
        when(userRepository.findByEmail("assistant@test.com")).thenReturn(Optional.of(assistantUser));
        when(userRepository.findByEmail("student@test.com")).thenReturn(Optional.of(studentUser));

        Map<String, Object> adminClaims = new HashMap<>();
        adminClaims.put("role", Role.ADMIN.name());
        adminToken = jwtService.generateAccessToken(1L, adminClaims);

        Map<String, Object> teacherClaims = new HashMap<>();
        teacherClaims.put("role", Role.TEACHER.name());
        teacherToken = jwtService.generateAccessToken(2L, teacherClaims);

        Map<String, Object> assistantClaims = new HashMap<>();
        assistantClaims.put("role", Role.ASSISTANT.name());
        assistantToken = jwtService.generateAccessToken(3L, assistantClaims);

        Map<String, Object> studentClaims = new HashMap<>();
        studentClaims.put("role", Role.STUDENT.name());
        studentToken = jwtService.generateAccessToken(4L, studentClaims);
    }

    @Test
    @DisplayName("Public endpoint should return 200 without token")
    void testPublicEndpointAccessibleWithoutToken() throws Exception {
        mockMvc.perform(get("/api/v1/demo/public"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value(200));
    }

    @Test
    @DisplayName("Swagger and OpenAPI endpoints should be publicly accessible")
    void testSwaggerEndpointsAccessibleWithoutToken() throws Exception {
        mockMvc.perform(get("/v3/api-docs"))
                .andExpect(status().isOk());
    }

    @Test
    @DisplayName("Unauthenticated request to protected endpoint should return 401 Unauthorized")
    void testUnauthenticatedReturns401() throws Exception {
        mockMvc.perform(get("/api/v1/admin/dashboard"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.errorCode").value("UNAUTHORIZED"));
    }

    @Test
    @DisplayName("ADMIN role can access Admin Dashboard (200 OK)")
    void testAdminCanAccessAdminDashboard() throws Exception {
        mockMvc.perform(get("/api/v1/admin/dashboard")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("Admin access granted"));
    }

    @Test
    @DisplayName("STUDENT role attempting Admin Dashboard returns 403 Forbidden")
    void testStudentAccessingAdminDashboardReturns403() throws Exception {
        mockMvc.perform(get("/api/v1/admin/dashboard")
                        .header("Authorization", "Bearer " + studentToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.status").value(403))
                .andExpect(jsonPath("$.errorCode").value("FORBIDDEN"));
    }

    @Test
    @DisplayName("TEACHER role can access Teacher Dashboard (200 OK)")
    void testTeacherCanAccessTeacherDashboard() throws Exception {
        mockMvc.perform(get("/api/v1/teacher/dashboard")
                        .header("Authorization", "Bearer " + teacherToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("Teacher access granted"));
    }

    @Test
    @DisplayName("TEACHER role attempting Admin Dashboard returns 403 Forbidden")
    void testTeacherAccessingAdminDashboardReturns403() throws Exception {
        mockMvc.perform(get("/api/v1/admin/dashboard")
                        .header("Authorization", "Bearer " + teacherToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.status").value(403));
    }

    @Test
    @DisplayName("ASSISTANT role can access Assistant Dashboard (200 OK)")
    void testAssistantCanAccessAssistantDashboard() throws Exception {
        mockMvc.perform(get("/api/v1/assistant/dashboard")
                        .header("Authorization", "Bearer " + assistantToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("Assistant access granted"));
    }

    @Test
    @DisplayName("STUDENT role can access Student Dashboard (200 OK)")
    void testStudentCanAccessStudentDashboard() throws Exception {
        mockMvc.perform(get("/api/v1/student/dashboard")
                        .header("Authorization", "Bearer " + studentToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("Student access granted"));
    }

    @Test
    @DisplayName("STUDENT role attempting Teacher Dashboard returns 403 Forbidden")
    void testStudentAccessingTeacherDashboardReturns403() throws Exception {
        mockMvc.perform(get("/api/v1/teacher/dashboard")
                        .header("Authorization", "Bearer " + studentToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.status").value(403));
    }

    @Test
    @DisplayName("@PreAuthorize: Any authenticated user can access /api/v1/demo/authenticated")
    void testAnyAuthenticatedUserCanAccessAuthenticatedDemo() throws Exception {
        mockMvc.perform(get("/api/v1/demo/authenticated")
                        .header("Authorization", "Bearer " + studentToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value(200));
    }

    @Test
    @DisplayName("@PreAuthorize: Admin Only method blocks non-admin with 403 Forbidden")
    void testPreAuthorizeAdminOnlyBlocksNonAdmin() throws Exception {
        mockMvc.perform(get("/api/v1/demo/admin-only")
                        .header("Authorization", "Bearer " + studentToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.status").value(403));

        mockMvc.perform(get("/api/v1/demo/admin-only")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk());
    }

    @Test
    @DisplayName("@PreAuthorize: Teacher Only method blocks non-teacher with 403 Forbidden")
    void testPreAuthorizeTeacherOnlyBlocksNonTeacher() throws Exception {
        mockMvc.perform(get("/api/v1/demo/teacher-only")
                        .header("Authorization", "Bearer " + assistantToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.status").value(403));

        mockMvc.perform(get("/api/v1/demo/teacher-only")
                        .header("Authorization", "Bearer " + teacherToken))
                .andExpect(status().isOk());
    }
}
