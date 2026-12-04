// Asks this server who is signed in. The browser never sees the client secret, the code, or the access token.
const app = document.querySelector('#app');
const params = new URLSearchParams(window.location.search);

const add = (parent, tag, text) => {
    const element = document.createElement(tag);
    if (text !== undefined) element.textContent = text;
    parent.append(element);
    return element;
};

const showSignedOut = () => {
    app.replaceChildren();
    const error = params.get('error');
    if (error) {
        const description = params.get('error_description');
        add(app, 'p', description ? `${error}: ${description}` : error).className = 'error';
    }
    add(app, 'p', 'Sign in with the HERE account this browser is already using.');
    // A normal navigation, not a fetch, so the browser can leave this site for HERE.
    const link = add(app, 'a', 'Sign in');
    link.href = '/login';
};

const showSignedIn = (data) => {
    app.replaceChildren();

    add(app, 'h2', 'Scopes');
    const scopes = add(app, 'ul');
    for (const scope of data.scopes) add(scopes, 'li', scope);

    add(app, 'h2', 'UserInfo');
    const claims = add(app, 'dl');
    for (const [claim, value] of Object.entries(data.user)) {
        add(claims, 'dt', claim);
        add(claims, 'dd', value);
    }

    // Sign out of this sample only.
    const button = add(app, 'button', 'Sign out');
    button.type = 'button';
    button.addEventListener('click', async () => {
        await fetch('/logout', { method: 'POST' });
        window.location.assign('/');
    });
};

const load = async () => {
    const response = await fetch('/api/me');
    if (response.status === 401) {
        showSignedOut();
        return;
    }
    if (!response.ok) {
        app.replaceChildren();
        add(app, 'p', 'Could not load the session.').className = 'error';
        return;
    }
    showSignedIn(await response.json());
};

load();
