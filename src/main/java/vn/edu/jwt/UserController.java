package vn.edu.jwt;

import java.time.Instant;
import java.util.List;
import org.springframework.data.domain.Sort;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/users")
class UserController {
    private final UserRepository users;

    UserController(UserRepository users) {
        this.users = users;
    }

    @GetMapping("/me")
    UserView me(@AuthenticationPrincipal Long userId) {
        return users.findById(userId).map(UserView::from)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Tài khoản không tồn tại"));
    }

    @GetMapping({"", "/"})
    List<UserView> list() {
        return users.findAll(Sort.by("id")).stream().map(UserView::from).toList();
    }

    record UserView(Long id, String fullName, String email, Instant createdAt) {
        static UserView from(UserAccount user) {
            return new UserView(user.id, user.fullName, user.email, user.createdAt);
        }
    }
}
