package vn.edu.jwt;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "users")
class UserAccount {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    Long id;
    @Column(nullable = false, length = 100)
    String fullName;
    @Column(nullable = false, unique = true, length = 254)
    String email;
    @Column(nullable = false, length = 60)
    String passwordHash;
    @Column(nullable = false)
    Instant createdAt;

    protected UserAccount() {}

    UserAccount(String fullName, String email, String passwordHash, Instant createdAt) {
        this.fullName = fullName;
        this.email = email;
        this.passwordHash = passwordHash;
        this.createdAt = createdAt;
    }
}
