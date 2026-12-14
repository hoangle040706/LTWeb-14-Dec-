package vn.edu.jwt;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
class PageController {
    @GetMapping("/")
    String index() {
        return "redirect:/login";
    }

    @GetMapping("/login")
    String login() {
        return "login";
    }

    @GetMapping("/user/profile")
    String profile() {
        return "profile";
    }
}
