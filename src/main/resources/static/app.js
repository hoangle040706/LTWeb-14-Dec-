const statusMessage = document.querySelector('#status');
const loginForm = document.querySelector('#login');
const profile = document.querySelector('#profile');

async function authPost(path, body) {
    const csrfResponse = await fetch('/auth/csrf');
    if (!csrfResponse.ok) throw new Error('Không thể kết nối. Vui lòng thử lại.');

    const csrf = await csrfResponse.json();
    const headers = { [csrf.headerName]: csrf.token };
    if (body) headers['Content-Type'] = 'application/json';
    return fetch(path, { method: 'POST', headers, body: body && JSON.stringify(body) });
}

if (loginForm) {
    loginForm.addEventListener('submit', async (event) => {
        event.preventDefault();
        const button = loginForm.querySelector('button');
        button.disabled = true;
        statusMessage.textContent = '';
        try {
            const response = await authPost('/auth/login', Object.fromEntries(new FormData(loginForm)));
            if (response.status === 401) throw new Error('Email hoặc mật khẩu không hợp lệ.');
            if (!response.ok) throw new Error('Đăng nhập thất bại. Vui lòng thử lại.');
            window.location.replace('/user/profile');
        } catch (error) {
            statusMessage.textContent = error.message;
        } finally {
            button.disabled = false;
        }
    });
}

if (profile) {
    const logout = document.querySelector('#logout');
    let accessToken;

    async function refreshAccess() {
        const response = await authPost('/auth/refresh');
        if (response.status === 401) {
            window.location.replace('/login');
            return false;
        }
        if (!response.ok) throw new Error('Không thể làm mới phiên. Vui lòng tải lại trang.');
        accessToken = (await response.json()).token;
        return true;
    }

    function fetchProfile() {
        return fetch('/users/me', { headers: { Authorization: 'Bearer ' + accessToken } });
    }

    async function loadProfile() {
        try {
            if (!await refreshAccess()) return;
            let response = await fetchProfile();
            if (response.status === 401) {
                if (!await refreshAccess()) return;
                response = await fetchProfile();
            }
            if (response.status === 401) {
                window.location.replace('/login');
                return;
            }
            if (!response.ok) throw new Error('Không thể tải hồ sơ. Vui lòng tải lại trang.');
            const user = await response.json();
            document.querySelector('#fullName').textContent = user.fullName;
            document.querySelector('#email').textContent = user.email;
            document.querySelector('#details').hidden = false;
            statusMessage.textContent = '';
        } catch (error) {
            statusMessage.textContent = error.message;
        } finally {
            if (accessToken) logout.disabled = false;
        }
    }

    logout.addEventListener('click', async () => {
        logout.disabled = true;
        try {
            const response = await authPost('/auth/logout');
            if (!response.ok) throw new Error('Không thể đăng xuất. Vui lòng thử lại.');
            accessToken = undefined;
            window.location.replace('/login');
        } catch (error) {
            statusMessage.textContent = error.message;
            logout.disabled = false;
        }
    });

    loadProfile();
}
