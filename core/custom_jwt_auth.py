from rest_framework.permissions import BasePermission
from tokenize import TokenError
from rest_framework_simplejwt.authentication import JWTAuthentication
from rest_framework import exceptions
from core.models import TokenBlacklistLogout, User
from rest_framework_simplejwt.tokens import RefreshToken

# Custom JWT configure
class CustomJWTAuthentication(JWTAuthentication):
    def authenticate(self, request):
        
        header = self.get_header(request)
        if header is None:
            print("No authorization header found")
            return None

        raw_token = self.get_raw_token(header)
        if raw_token is None:
            print("No token found in authorization header")
            return None

        try:
            validated_token = self.get_validated_token(raw_token)
            user = self.get_user(validated_token)
            print(f"User authenticated: {user.username} (ID: {user.user_id})")
            return (user, validated_token)

        except TokenError as e:
            print(f"Token validation failed: {str(e)}")
            raise exceptions.AuthenticationFailed(str(e))

    def get_user(self, validated_token):
        try:
            user_id = validated_token['user_id']
            user = User.objects.get(user_id=user_id)
            print(f"User retrieved from token: {user.username}")
            return user
        except User.DoesNotExist:
            print(f"User not found for ID: {user_id}")
            raise exceptions.AuthenticationFailed('User not found', code='user_not_found')
        except KeyError:
            print("Invalid token - missing user_id")
            raise exceptions.AuthenticationFailed('Invalid token')

# Utility function to get tokens for user
def get_tokens_for_user(user):
    print(f"Generating tokens for user: {user.username}")
    
    refresh = RefreshToken.for_user(user)
    
    # Add custom claims
    refresh['user_id'] = user.user_id
    refresh['username'] = user.username
    refresh['role'] = user.role
    
    print(f"Tokens generated successfully for user: {user.username}")
    return {
        'refresh': str(refresh),
        'access': str(refresh.access_token),
    }

# Function to validate if token is blacklisted
def validate_token_not_blacklisted(request):
    validated_token = request.auth
    if not validated_token:
        print("No token found in request")
        raise exceptions.AuthenticationFailed("No token found.")

    if isinstance(validated_token, bytes):
        validated_token = validated_token.decode("utf-8")

    is_blacklisted = TokenBlacklistLogout.objects.filter(
        user=request.user,
        token=str(validated_token),
        is_expired=True
    ).exists()

    if is_blacklisted:
        print(f"Blacklisted token used by user: {request.user.username}")
        raise exceptions.AuthenticationFailed("Token blacklisted. Please login again.")
    
    print(f"Token validation passed for user: {request.user.username}")

# Custom Permission Classes
class IsAuthenticatedCustom(BasePermission):
    """
    Custom permission class that works with your User model
    """
    def has_permission(self, request, view):
        
        if not (request.user and hasattr(request.user, 'user_id')):
            print("Permission denied - No user or user_id")
            return False

        validated_token = request.auth
        if not validated_token:
            print("Permission denied - No access token")
            raise exceptions.AuthenticationFailed("Access token missing.")
        
        if isinstance(validated_token, bytes):
            validated_token = validated_token.decode("utf-8")

        is_blacklisted = TokenBlacklistLogout.objects.filter(
            user=request.user,
            token=str(validated_token),
            is_expired=True
        ).exists()

        if is_blacklisted:
            print(f"Permission denied - Blacklisted token for user: {request.user.username}")
            raise exceptions.AuthenticationFailed("This access token has been blacklisted. Please log in again.")

        print(f"IsAuthenticatedCustom permission granted for user: {request.user.username}")
        return True

class IsAdminCustom(BasePermission):
    """
    Allows access only to admin users.
    """
    def has_permission(self, request, view):
        
        # token check
        validate_token_not_blacklisted(request)

        user = request.user
        if not user or not hasattr(user, 'user_id'):
            print("Admin permission denied - No user or user_id")
            return False

        if not getattr(user, 'is_admin', False):
            print(f"Admin permission denied - User {user.username} is not admin")
            return False

        print(f"IsAdminCustom permission granted for admin: {user.username}")
        return True

class IsMemberUser(BasePermission):
    """
    Permission class to allow access only to member users
    for member-only content.
    """
    message = "You must be a member to access this content."

    def has_permission(self, request, view):
        
        is_member = request.user and request.user.is_authenticated and request.user.is_member
        
        if not is_member:
            print(f"Member permission denied - User {getattr(request.user, 'username', 'Unknown')} is not a member")
        
        print(f"IsMemberUser permission granted for member: {request.user.username}")
        return is_member

    def has_object_permission(self, request, view, obj):
        
        # Check object level: member-only article
        if hasattr(obj, 'is_member_only') and obj.is_member_only:
            is_member = request.user.is_authenticated and request.user.is_member
            if not is_member:
                print(f"Object member permission denied for article: {getattr(obj, 'article_title', 'Unknown')}")
            return is_member
        
        print("Object member permission granted (not member-only content)")
        return True